/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use libipc_rust::wire::{ByteString, Decoder, Encoder};

use super::dns_over_udp::start_udp_dns_server_answering_after;
use super::harness::{TestHttpServer, TestService, default_options, monotonic_now, run_test, start_request};
use crate::ipc_types::{
    AK_Duration, HTTP_Cookie_IncludeCredentials, RequestServer_SiteBinding, Requests_ALPNHttpVersion,
    Requests_NetworkError, Requests_RequestTimingInfo, request_server, request_server_control,
};

struct FinishedRequest {
    timing_info: Requests_RequestTimingInfo,
    network_error: Option<Requests_NetworkError>,
    /// Wall-clock time from starting the request until RequestServer reported it finished.
    elapsed: Duration,
}

/// Fetches a small response from a local HTTP server.
async fn fetch(service: &mut TestService) -> FinishedRequest {
    fetch_from_host(service, "127.0.0.1").await
}

/// Fetches a small response from a local HTTP server, through the given name for it.
async fn fetch_from_host(service: &mut TestService, host: &str) -> FinishedRequest {
    let server = TestHttpServer::start(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: 5\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         \r\n\
         hello",
    )
    .await;

    let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
    let started_at = Instant::now();
    client.post(request_server::messages::StartRequest {
        include_credentials: HTTP_Cookie_IncludeCredentials::No,
        ..start_request(1, &format!("http://{host}:{}/resource", server.port()))
    });
    let finished = client.wait_for_request_finished(1).await;

    FinishedRequest {
        timing_info: finished.timing_info,
        network_error: finished.network_error,
        elapsed: started_at.elapsed(),
    }
}

#[test]
fn request_timing_info_rejects_invalid_alpn_version() {
    let mut encoder = Encoder::new();
    encoder
        .encode(&Requests_RequestTimingInfo::default())
        .expect("timing info encodes");
    let (mut bytes, _) = encoder.finish();

    // NB: The version is the last of what the timing info is encoded as.
    let invalid_version = Requests_ALPNHttpVersion::Http3 as i32 + 1;
    let version_offset = bytes.len() - size_of::<i32>();
    bytes[version_offset..].copy_from_slice(&invalid_version.to_ne_bytes());

    let mut decoder = Decoder::new(&bytes, std::iter::empty());
    assert!(decoder.decode::<Requests_RequestTimingInfo>().is_err());
}

// Every timing phase is an offset from the start of the request, so they must be ordered and none may exceed the
// wall-clock time the request took.
#[test]
fn timing_phases_are_ordered_and_bounded_by_the_request_duration() {
    run_test(default_options(), async |mut service| {
        let finished = fetch(&mut service).await;
        assert_eq!(finished.network_error, None);

        let timing = finished.timing_info;
        assert!(timing.domain_lookup_start_microseconds >= 0);
        assert!(timing.domain_lookup_end_microseconds >= timing.domain_lookup_start_microseconds);
        assert!(timing.connect_start_microseconds >= timing.domain_lookup_end_microseconds);
        assert!(timing.connect_end_microseconds >= timing.connect_start_microseconds);
        assert!(timing.request_start_microseconds >= timing.connect_end_microseconds);
        assert!(timing.request_end_microseconds >= timing.request_start_microseconds);
        assert!(timing.response_start_microseconds >= timing.request_end_microseconds);
        assert!(timing.response_end_microseconds >= timing.response_start_microseconds);
        assert!(timing.response_end_microseconds > 0);
        assert!(i128::from(timing.response_end_microseconds) <= finished.elapsed.as_micros() as i128);

        assert_eq!(timing.encoded_body_size, 5);
        assert_eq!(timing.http_version_alpn_identifier, Requests_ALPNHttpVersion::Http1_1);
    });
}

// Without a TLS handshake there is no secure connection start, rather than one coinciding with the TCP connection.
#[test]
fn plain_http_has_no_secure_connection_start() {
    run_test(default_options(), async |mut service| {
        let finished = fetch(&mut service).await;
        assert_eq!(finished.timing_info.secure_connect_start_microseconds, 0);
    });
}

// The request ends once its last byte is sent, so the time the server takes to answer comes after it.
#[test]
fn request_ends_before_the_server_answers() {
    const SERVER_DELAY: Duration = Duration::from_millis(200);

    run_test(default_options(), async |mut service| {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("a local port to listen on");
        let port = listener.local_addr().expect("the address of the listener").port();
        tokio::task::spawn_local(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(byte_count) => request.extend_from_slice(&buffer[..byte_count]),
                }
            }
            tokio::time::sleep(SERVER_DELAY).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                .await;
            let _ = socket.shutdown().await;
        });

        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        client.post(request_server::messages::StartRequest {
            include_credentials: HTTP_Cookie_IncludeCredentials::No,
            ..start_request(1, &format!("http://127.0.0.1:{port}/resource"))
        });
        let finished = client.wait_for_request_finished(1).await;
        assert_eq!(finished.network_error, None);

        let timing = finished.timing_info;
        assert!(timing.request_end_microseconds >= timing.request_start_microseconds);
        assert!(
            i128::from(timing.response_start_microseconds - timing.request_end_microseconds)
                >= SERVER_DELAY.as_micros() as i128
        );
    });
}

// The service looks the host up itself before curl's transfer starts, so the lookup has to be part of the timing info,
// rather than leaving the DNS phase empty and the connection seeming to start as soon as the request does.
#[test]
fn timing_info_includes_the_dns_lookup() {
    const LOOKUP_DELAY: Duration = Duration::from_millis(200);

    let (dns_port, _) = start_udp_dns_server_answering_after(LOOKUP_DELAY);
    run_test(default_options(), async move |mut service| {
        service.post(request_server_control::messages::SetDnsServer {
            host_or_address: ByteString(b"127.0.0.1".to_vec()),
            port: dns_port,
            use_tls: false,
            validate_dnssec_locally: false,
        });
        let finished = fetch_from_host(&mut service, "far-away-dns.test").await;
        assert_eq!(finished.network_error, None);

        let timing = finished.timing_info;
        let delay = i64::try_from(LOOKUP_DELAY.as_micros()).unwrap();
        assert!(timing.domain_lookup_end_microseconds - timing.domain_lookup_start_microseconds >= delay);
        assert!(timing.connect_start_microseconds >= timing.domain_lookup_end_microseconds);
        assert!(timing.request_start_microseconds >= delay);
        assert!(i128::from(timing.response_end_microseconds) <= finished.elapsed.as_micros() as i128);
    });
}

// A request can wait in its connection before the service reads it, such as while the service starts up. Its timing
// info counts from when the client made it, so that its phases are not put earlier than they happened.
#[test]
fn timing_info_counts_from_when_the_client_made_the_request() {
    const WAIT: Duration = Duration::from_millis(300);

    run_test(default_options(), async |mut service| {
        let server =
            TestHttpServer::start("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        let now = monotonic_now().0;
        let requested_at = libhttp_rust::time::Duration::from_milliseconds(now.to_floored_milliseconds() - 300);
        client.post(request_server::messages::StartRequest {
            include_credentials: HTTP_Cookie_IncludeCredentials::No,
            requested_at: AK_Duration(requested_at),
            ..start_request(1, &server.url("/resource"))
        });
        let finished = client.wait_for_request_finished(1).await;
        assert_eq!(finished.network_error, None);

        let wait = i64::try_from(WAIT.as_micros()).unwrap();
        assert!(finished.timing_info.domain_lookup_start_microseconds >= wait);
        assert!(finished.timing_info.response_end_microseconds >= wait);
    });
}

// A client cannot move the start of its request's timing info back by more than a minute.
#[test]
fn timing_info_counts_from_no_more_than_a_minute_before_the_request_was_read() {
    run_test(default_options(), async |mut service| {
        let server =
            TestHttpServer::start("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        client.post(request_server::messages::StartRequest {
            include_credentials: HTTP_Cookie_IncludeCredentials::No,
            requested_at: AK_Duration(libhttp_rust::time::Duration::ZERO),
            ..start_request(1, &server.url("/resource"))
        });
        let finished = client.wait_for_request_finished(1).await;
        assert_eq!(finished.network_error, None);
        assert!(finished.timing_info.domain_lookup_start_microseconds <= 61_000_000);
    });
}
