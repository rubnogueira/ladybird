/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! Requests to different hosts that one HTTP/2 connection may serve.

use std::ffi::CString;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::ffi::OsStrExt;

use libhttp_rust::cache::CacheMode;

use super::harness::{TemporaryDirectory, TestClient, default_options, run_test, start_request};
use super::http2_connection_specific_fields::{
    CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_HEADER_SIZE, FRAME_TYPE_HEADERS,
    FRAME_TYPE_SETTINGS, append_frame, append_literal_field,
};
use super::tls_server::{ApplicationProtocol, TlsServer, TlsStream};
use crate::ipc_types::{
    HTTP_CacheMode, HTTP_Cookie_IncludeCredentials, RequestServer_SiteBinding, Requests_NetworkError, request_server,
};

// Made with OpenSSL, as EC keys on prime256v1, valid from 2019 to 2050. The CA is the only root that the service
// trusts. The shared certificate is for a.test and b.test, the other one for a.test only.
const CA_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgICEAAwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSQ29hbGVz
Y2luZyBUZXN0IENBMCAXDTE5MDEwMTAwMDAwMFoYDzIwNTAwMTAxMDAwMDAwWjAd
MRswGQYDVQQDDBJDb2FsZXNjaW5nIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAS0MueA4DpyvjyA6XHGb2G5Ad0LDbBVBoPz+OwKijUa4xSu5O58mXtz
7kwSmloMSwsGDJ3LFOdYGHEthe3UsdMBo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUx+Gz0QkEAU/2q6++vCc6RpgQ1fAwCgYI
KoZIzj0EAwIDSAAwRQIgKTu+529PA3cqrYn2LmZDGc3KMT8QsbY4YxBNLPBvVgkC
IQDLmK2FMV2r/e4kXiwnIqaMoHSWbFke+wiz6nvJSnSDFA==
-----END CERTIFICATE-----
";
const SHARED_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBcDCCARagAwIBAgICEAEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSQ29hbGVz
Y2luZyBUZXN0IENBMCAXDTE5MDEwMTAwMDAwMFoYDzIwNTAwMTAxMDAwMDAwWjAR
MQ8wDQYDVQQDDAZhLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATaXCvc
aqcSxiaEKZ6TOyDrfAfowtFVbThBOoxRpeQ9SHG0NT9TM3vG2Q6ae8Eoa9yaY/8e
S3DymfL8ez/9jtjto1AwTjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAT
BgNVHSUEDDAKBggrBgEFBQcDATAZBgNVHREEEjAQggZhLnRlc3SCBmIudGVzdDAK
BggqhkjOPQQDAgNIADBFAiEA6kRY7NN529cuDwxS6a0rmPTwTckB4gbq888FowW0
7WICIGAW9nk6Rt4ElQbYM00oCxzB/YpQxLaZJxLM2bZPxHiY
-----END CERTIFICATE-----
";
const SHARED_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZUwsjQfaxxjAtNmT
zSmQ9yvjnKt645MBRuifFyTRz42hRANCAATaXCvcaqcSxiaEKZ6TOyDrfAfowtFV
bThBOoxRpeQ9SHG0NT9TM3vG2Q6ae8Eoa9yaY/8eS3DymfL8ez/9jtjt
-----END PRIVATE KEY-----
";
const A_ONLY_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIBaDCCAQ6gAwIBAgICEAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSQ29hbGVz
Y2luZyBUZXN0IENBMCAXDTE5MDEwMTAwMDAwMFoYDzIwNTAwMTAxMDAwMDAwWjAR
MQ8wDQYDVQQDDAZhLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQKibnR
Eo53g7ZL0jscdvlHDX0gkG3H/xoX9fD7cwFIQUg2945gozkfJajYFxaMkLgc1B1+
gfn3IFxhuMPyS1bvo0gwRjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAT
BgNVHSUEDDAKBggrBgEFBQcDATARBgNVHREECjAIggZhLnRlc3QwCgYIKoZIzj0E
AwIDSAAwRQIhAKbYsffj4jtuVOYzfP3uJ6FLbi3uwdKRBCtne+0KTZhRAiBAbYFB
LLoH8hI5axdC9HuofXo5/Ma/oroL7BKPAhWCJQ==
-----END CERTIFICATE-----
";
const A_ONLY_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHpm3J0S1WP/YOa7D
xV13Znb9OA78zUXgGTVy9CxfPnyhRANCAAQKibnREo53g7ZL0jscdvlHDX0gkG3H
/xoX9fD7cwFIQUg2945gozkfJajYFxaMkLgc1B1+gfn3IFxhuMPyS1bv
-----END PRIVATE KEY-----
";

/// Answers each request on a connection with an empty response: 421 Misdirected Request if `is_misdirected` says so for
/// the name that the client asked the connection for and the stream of the request, and 200 OK otherwise.
fn serve(stream: &mut TlsStream, is_misdirected: impl Fn(&str, u32) -> bool, response_fields: &[(&str, &str)]) {
    let server_name = stream.server_name().unwrap_or_default();
    let mut settings = Vec::new();
    append_frame(&mut settings, FRAME_TYPE_SETTINGS, 0, 0, &[]);
    if !stream.write_all(&settings) {
        return;
    }

    let mut received = Vec::new();
    let mut offset = 0;
    let mut chunk = [0; 4096];
    while let Some(count) = stream.read(&mut chunk) {
        received.extend_from_slice(&chunk[..count]);
        if offset == 0 {
            if received.len() < CLIENT_PREFACE.len() {
                continue;
            }
            offset = CLIENT_PREFACE.len();
        }
        let mut response = Vec::new();
        while received.len() >= offset + FRAME_HEADER_SIZE {
            let length = usize::from(received[offset]) << 16
                | usize::from(received[offset + 1]) << 8
                | usize::from(received[offset + 2]);
            if received.len() < offset + FRAME_HEADER_SIZE + length {
                break;
            }
            let (frame_type, flags) = (received[offset + 3], received[offset + 4]);
            let stream_id = u32::from_be_bytes(received[offset + 5..offset + 9].try_into().unwrap()) & 0x7fff_ffff;
            if frame_type == FRAME_TYPE_SETTINGS && flags & FLAG_ACK == 0 {
                append_frame(&mut response, FRAME_TYPE_SETTINGS, FLAG_ACK, 0, &[]);
            }
            if frame_type == FRAME_TYPE_HEADERS {
                // ":status: 200", from the static table, or ":status: 421", a literal value for its name in that table.
                let block = if is_misdirected(&server_name, stream_id) {
                    vec![0x08, 0x03, b'4', b'2', b'1']
                } else {
                    let mut block = vec![0x88];
                    for (name, value) in response_fields {
                        append_literal_field(&mut block, name, value);
                    }
                    block
                };
                append_frame(
                    &mut response,
                    FRAME_TYPE_HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    stream_id,
                    &block,
                );
            }
            offset += FRAME_HEADER_SIZE + length;
        }
        if !response.is_empty() && !stream.write_all(&response) {
            return;
        }
    }
}

fn start_server(certificate: &str, key: &str) -> TlsServer {
    TlsServer::start_serving_concurrently(certificate, key, ApplicationProtocol::Http2, |stream| {
        serve(stream, |_, _| false, &[]);
    })
}

/// Runs the service trusting only the test CA, with coalescing as `coalesce` says, and then `test`.
fn run_test_coalescing<Test: Future<Output = ()>>(coalesce: bool, test: impl FnOnce(TestClient) -> Test) {
    let directory = TemporaryDirectory::new("http2-connection-coalescing");
    let path = directory.path().join("ca.pem");
    std::fs::write(&path, CA_CERTIFICATE).expect("the CA is written");
    let options = crate::server::Options {
        certificate_path: Some(CString::new(path.as_os_str().as_bytes()).expect("a path holds no NUL")),
        is_test_mode: true,
        curl_has_coalesce: coalesce,
        ..default_options()
    };
    run_test(options, async |mut service| {
        let client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;
        test(client).await;
    });
}

async fn fetch(client: &mut TlsClient<'_>, request_id: u64, host: &str) -> Option<Requests_NetworkError> {
    client.0.post(request_server::messages::StartRequest {
        cache_mode: HTTP_CacheMode(CacheMode::NoStore),
        include_credentials: HTTP_Cookie_IncludeCredentials::No,
        ..start_request(request_id, &format!("https://{host}:{}/", client.1.port()))
    });
    client.0.wait_for_request_finished(request_id).await.network_error
}

struct TlsClient<'a>(TestClient, &'a TlsServer);

#[test]
fn requests_to_hosts_that_a_certificate_covers_share_a_connection() {
    let server = start_server(SHARED_CERTIFICATE, SHARED_KEY);
    run_test_coalescing(true, async |client| {
        let mut client = TlsClient(client, &server);
        assert_eq!(fetch(&mut client, 1, "a.test").await, None);
        assert_eq!(fetch(&mut client, 2, "b.test").await, None);
        assert_eq!(server.connection_count(), 1);
    });
}

#[test]
fn requests_to_different_hosts_share_no_connection_without_coalescing() {
    let server = start_server(SHARED_CERTIFICATE, SHARED_KEY);
    run_test_coalescing(false, async |client| {
        let mut client = TlsClient(client, &server);
        assert_eq!(fetch(&mut client, 1, "a.test").await, None);
        assert_eq!(fetch(&mut client, 2, "b.test").await, None);
        assert_eq!(server.connection_count(), 2);
    });
}

#[test]
fn a_connection_is_not_shared_with_a_host_its_certificate_does_not_cover() {
    let server = start_server(A_ONLY_CERTIFICATE, A_ONLY_KEY);
    run_test_coalescing(true, async |client| {
        let mut client = TlsClient(client, &server);
        assert_eq!(fetch(&mut client, 1, "a.test").await, None);
        // The request to b.test gets a connection of its own, whose certificate the service refuses.
        assert!(fetch(&mut client, 2, "b.test").await.is_some());
        assert_eq!(server.connection_count(), 2);
    });
}

// RFC 9110, 15.5.20. 421 Misdirected Request
// Clients receiving a 421 (Misdirected Request) response from a server MAY retry the request -- whether or not the
// original request method was idempotent -- over a different connection.
#[test]
fn a_misdirected_request_goes_again_over_a_connection_of_its_own() {
    // The request to b.test is the second on the connection to a.test, which answers it with a 421.
    let server =
        TlsServer::start_serving_concurrently(SHARED_CERTIFICATE, SHARED_KEY, ApplicationProtocol::Http2, |stream| {
            serve(
                stream,
                |server_name, stream_id| server_name == "a.test" && stream_id == 3,
                &[],
            );
        });
    run_test_coalescing(true, async |client| {
        let mut client = TlsClient(client, &server);
        assert_eq!(fetch(&mut client, 1, "a.test").await, None);
        assert_eq!(fetch(&mut client, 2, "b.test").await, None);
        assert_eq!(server.connection_count(), 2);
        // Each host keeps its connection.
        assert_eq!(fetch(&mut client, 3, "a.test").await, None);
        assert_eq!(fetch(&mut client, 4, "b.test").await, None);
        assert_eq!(server.connection_count(), 2);
    });
}

// A connection that several hosts share is one to each of them, whichever of them used it last. So a request to an
// origin that advertises HTTP/3 goes over it rather than to the alternative service.
#[test]
fn a_shared_connection_keeps_each_host_off_its_alternative_service() {
    // Nothing answers on the port of the alternative, so anything sent there stays in the socket to be read.
    let alternative = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a local port for the alternative");
    alternative
        .set_nonblocking(true)
        .expect("the socket of the alternative does not block");
    let alt_svc = format!(
        "h3=\":{}\"",
        alternative.local_addr().expect("the address of the alternative").port()
    );
    let server = TlsServer::start_serving_concurrently(SHARED_CERTIFICATE, SHARED_KEY, ApplicationProtocol::Http2, {
        move |stream| serve(stream, |_, _| false, &[("alt-svc", &alt_svc)])
    });
    run_test_coalescing(true, async |client| {
        let mut client = TlsClient(client, &server);
        assert_eq!(fetch(&mut client, 1, "a.test").await, None);
        assert_eq!(fetch(&mut client, 2, "b.test").await, None);
        assert_eq!(fetch(&mut client, 3, "a.test").await, None);
        let mut buffer = [0; 2048];
        assert!(
            alternative.recv(&mut buffer).is_err(),
            "nothing is sent to the alternative service"
        );
        assert_eq!(server.connection_count(), 1);
    });
}
