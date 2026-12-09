/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

use libhttp_rust::cache::CacheMode;

use super::certificate_exceptions::{CA_CERTIFICATE, DEVICE_NAME_CERTIFICATE, DEVICE_NAME_KEY, run_test_trusting};
use super::harness::{TestClient, start_request, wire_url};
use super::http2_connection_specific_fields::{
    CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_HEADER_SIZE, FRAME_TYPE_HEADERS,
    FRAME_TYPE_SETTINGS, append_frame, append_literal_field,
};
use super::tls_server::{ApplicationProtocol, TlsServer, TlsStream};
use crate::ipc_types::{
    HTTP_CacheMode, HTTP_Cookie_IncludeCredentials, RequestServer_CacheLevel, RequestServer_SiteBinding, request_server,
};

/// Answers every request of an HTTP/2 client, on the stream that it came on, with the given fields and no body, until
/// the client closes the connection.
fn serve_every_request(stream: &mut TlsStream, response_fields: &[(&str, &str)]) {
    let mut settings = Vec::new();
    append_frame(&mut settings, FRAME_TYPE_SETTINGS, 0, 0, &[]);
    append_frame(&mut settings, FRAME_TYPE_SETTINGS, FLAG_ACK, 0, &[]);
    if !stream.write_all(&settings) {
        return;
    }

    let mut received = Vec::new();
    let mut offset = 0;
    let mut chunk = [0; 4096];
    loop {
        let Some(count) = stream.read(&mut chunk) else {
            return;
        };
        received.extend_from_slice(&chunk[..count]);
        if offset == 0 {
            if received.len() < CLIENT_PREFACE.len() {
                continue;
            }
            offset = CLIENT_PREFACE.len();
        }
        while received.len() >= offset + FRAME_HEADER_SIZE {
            let length = usize::from(received[offset]) << 16
                | usize::from(received[offset + 1]) << 8
                | usize::from(received[offset + 2]);
            if received.len() < offset + FRAME_HEADER_SIZE + length {
                break;
            }
            if received[offset + 3] == FRAME_TYPE_HEADERS {
                let stream_id = u32::from_be_bytes(
                    received[offset + 5..offset + 9]
                        .try_into()
                        .expect("a frame header ends with a stream identifier"),
                ) & 0x7fff_ffff;
                // ":status: 200", from the static table.
                let mut block = vec![0x88];
                for (name, value) in response_fields {
                    append_literal_field(&mut block, name, value);
                }
                let mut response = Vec::new();
                append_frame(
                    &mut response,
                    FRAME_TYPE_HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    stream_id,
                    &block,
                );
                if !stream.write_all(&response) {
                    return;
                }
            }
            offset += FRAME_HEADER_SIZE + length;
        }
    }
}

// An origin that advertises HTTP/3 as an alternative service is still reached over the HTTP/2 connection that is open
// to it, rather than over a new connection to the alternative.
#[test]
fn request_reuses_open_http2_connection_over_alternative_service() {
    run_test_trusting(CA_CERTIFICATE, async |mut service| {
        // Nothing answers on the port of the alternative, so anything sent there stays in the socket to be read.
        let alternative = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a local port for the alternative");
        alternative
            .set_nonblocking(true)
            .expect("the socket of the alternative does not block");
        let alt_svc = format!(
            "h3=\":{}\"",
            alternative.local_addr().expect("the address of the alternative").port()
        );

        let connections = Arc::new(AtomicUsize::new(0));
        let server = TlsServer::start(DEVICE_NAME_CERTIFICATE, DEVICE_NAME_KEY, ApplicationProtocol::Http2, {
            let connections = connections.clone();
            move |stream| {
                connections.fetch_add(1, Ordering::Relaxed);
                serve_every_request(stream, &[("alt-svc", &alt_svc)]);
            }
        });

        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        for request_id in 1..=2 {
            client.post(request_server::messages::StartRequest {
                cache_mode: HTTP_CacheMode(CacheMode::NoStore),
                include_credentials: HTTP_Cookie_IncludeCredentials::No,
                ..start_request(request_id, &format!("https://device.test:{}/", server.port()))
            });
            let headers = client.wait_for_headers(request_id).await;
            assert_eq!(headers.http_version.0, b"http/2");
            let finished = client.wait_for_request_finished(request_id).await;
            assert_eq!(finished.network_error, None);
        }

        let mut buffer = [0; 2048];
        assert!(
            alternative.recv(&mut buffer).is_err(),
            "nothing is sent to the alternative service"
        );
        assert_eq!(connections.load(Ordering::Relaxed), 1);
    });
}

// A preconnect to an origin that advertises HTTP/3 as an alternative service makes an HTTP/2 connection, which the
// request that it connects ahead of goes over rather than over a new connection to the alternative.
#[test]
fn request_reuses_preconnected_connection_over_alternative_service() {
    run_test_trusting(CA_CERTIFICATE, async |mut service| {
        // Nothing answers on the port of the alternative, so anything sent there stays in the socket to be read.
        let alternative = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a local port for the alternative");
        alternative
            .set_nonblocking(true)
            .expect("the socket of the alternative does not block");
        let alt_svc = format!(
            "h3=\":{}\"",
            alternative.local_addr().expect("the address of the alternative").port()
        );
        let server = TlsServer::start_serving_concurrently(
            DEVICE_NAME_CERTIFICATE,
            DEVICE_NAME_KEY,
            ApplicationProtocol::Http2,
            move |stream| serve_every_request(stream, &[("alt-svc", &alt_svc)]),
        );
        let url = format!("https://device.test:{}/", server.port());
        let fetch = async |client: &mut TestClient, request_id| {
            client.post(request_server::messages::StartRequest {
                cache_mode: HTTP_CacheMode(CacheMode::NoStore),
                include_credentials: HTTP_Cookie_IncludeCredentials::No,
                ..start_request(request_id, &url)
            });
            let headers = client.wait_for_headers(request_id).await;
            assert_eq!(headers.http_version.0, b"http/2");
            let finished = client.wait_for_request_finished(request_id).await;
            assert_eq!(finished.network_error, None);
        };

        // NB: A process that serves any site keeps the connections of each client apart, but learns of alternative
        //     services for all of them.
        let mut first_client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        fetch(&mut first_client, 1).await;

        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        client.post(request_server::messages::EnsureConnection {
            request_id: 1,
            url: wire_url(&url),
            cache_level: RequestServer_CacheLevel::CreateConnection,
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while server.connection_count() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(server.connection_count(), 2);
        // NB: The connect-only transfer is done once the connection is made, which leaves the connection in the pool.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        fetch(&mut client, 2).await;
        let mut buffer = [0; 2048];
        assert!(
            alternative.recv(&mut buffer).is_err(),
            "nothing is sent to the alternative service"
        );
        assert_eq!(server.connection_count(), 2);
    });
}

// An alternative service on the origin's own host and port races a connection over TCP, so a network that drops
// HTTP/3 delays the request by a moment rather than by the connect timeout. Once the connection over TCP has won, later
// requests no longer try the alternative.
#[test]
fn request_races_an_unreachable_alternative_on_the_origin_against_tcp() {
    run_test_trusting(CA_CERTIFICATE, async |mut service| {
        let origin_port = Arc::new(AtomicU16::new(0));
        let server = TlsServer::start_serving_concurrently(
            DEVICE_NAME_CERTIFICATE,
            DEVICE_NAME_KEY,
            ApplicationProtocol::Http2,
            {
                let origin_port = origin_port.clone();
                move |stream| {
                    let port = origin_port.load(Ordering::Relaxed);
                    serve_every_request(stream, &[("alt-svc", &format!("h3=\":{port}\""))]);
                }
            },
        );
        origin_port.store(server.port(), Ordering::Relaxed);
        // Nothing answers HTTP/3 on the origin's port, so anything sent there stays in the socket to be read.
        let alternative = UdpSocket::bind((Ipv4Addr::LOCALHOST, server.port())).expect("the origin's port over UDP");
        alternative
            .set_nonblocking(true)
            .expect("the socket of the alternative does not block");
        let url = format!("https://device.test:{}/", server.port());

        // NB: A process that serves any site keeps the connections of each client apart, so each request below finds
        //     no connection open to the origin, but they all learn of its alternative service.
        let mut elapsed = Vec::new();
        for request_id in 1..=3 {
            let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
            let started_at = std::time::Instant::now();
            client.post(request_server::messages::StartRequest {
                cache_mode: HTTP_CacheMode(CacheMode::NoStore),
                include_credentials: HTTP_Cookie_IncludeCredentials::No,
                ..start_request(request_id, &url)
            });
            let headers = client.wait_for_headers(request_id).await;
            assert_eq!(headers.http_version.0, b"http/2");
            let finished = client.wait_for_request_finished(request_id).await;
            assert_eq!(finished.network_error, None);
            elapsed.push(started_at.elapsed());

            let mut buffer = [0; 2048];
            let mut datagrams = 0;
            while alternative.recv(&mut buffer).is_ok() {
                datagrams += 1;
            }
            match request_id {
                1 => assert_eq!(datagrams, 0, "the alternative is not known yet"),
                2 => assert!(datagrams > 0, "the alternative is tried"),
                _ => assert_eq!(datagrams, 0, "the alternative that lost is not tried again"),
            }
        }
        assert!(
            elapsed[1] < std::time::Duration::from_secs(1),
            "the request does not wait out the connect timeout, but took {:?}",
            elapsed[1]
        );
    });
}
