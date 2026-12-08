/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! Requests to an origin that speaks HTTP/1.x, which serves one request at a time over each connection.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use libhttp_rust::cache::CacheMode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::harness::{TestClient, default_options, run_test, start_request};
use crate::ipc_types::{HTTP_CacheMode, HTTP_Cookie_IncludeCredentials, RequestServer_SiteBinding, request_server};

/// How long the server takes to answer a request for /slow.
const SLOW_RESPONSE_DELAY: Duration = Duration::from_millis(300);

/// A local HTTP/1.1 server that keeps its connections open, answers requests for /slow only after a while, and counts
/// the connections that it accepts.
struct KeepAliveServer {
    port: u16,
    connection_count: Rc<Cell<usize>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl KeepAliveServer {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("a local port to listen on");
        let port = listener.local_addr().expect("the address of the listener").port();
        let connection_count = Rc::new(Cell::new(0));

        let count = connection_count.clone();
        let accept_task = tokio::task::spawn_local(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.set(count.get() + 1);
                tokio::task::spawn_local(async move {
                    let mut received = Vec::new();
                    let mut buffer = [0; 4096];
                    loop {
                        while let Some(head_end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                            let is_slow = received[..head_end].starts_with(b"GET /slow ");
                            received.drain(..head_end + 4);
                            if is_slow {
                                tokio::time::sleep(SLOW_RESPONSE_DELAY).await;
                            }
                            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
                            if socket.write_all(response).await.is_err() {
                                return;
                            }
                        }
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(byte_count) => received.extend_from_slice(&buffer[..byte_count]),
                        }
                    }
                });
            }
        });

        Self {
            port,
            connection_count,
            accept_task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for KeepAliveServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

fn start(client: &TestClient, request_id: u64, url: &str) {
    client.post(request_server::messages::StartRequest {
        cache_mode: HTTP_CacheMode(CacheMode::NoStore),
        include_credentials: HTTP_Cookie_IncludeCredentials::No,
        ..start_request(request_id, url)
    });
}

async fn wait_for(client: &mut TestClient, request_ids: impl IntoIterator<Item = u64>) {
    for request_id in request_ids {
        assert_eq!(client.wait_for_request_to_finish(request_id).await.network_error, None);
    }
}

// A request to an origin known to speak HTTP/1.x waits for a connection while another holds the only one. It gets the
// connection made for it, or the other one once that is idle, and the connections it doesn't take serve later ones.
#[test]
fn requests_that_wait_for_an_http1_connection_all_complete() {
    run_test(default_options(), async |mut service| {
        let server = KeepAliveServer::start().await;
        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;

        // The first response tells the service that the origin speaks HTTP/1.1, and leaves its connection idle.
        start(&client, 1, &server.url("/first"));
        wait_for(&mut client, [1]).await;
        assert_eq!(server.connection_count.get(), 1);

        start(&client, 2, &server.url("/slow"));
        for request_id in 3..=6 {
            start(&client, request_id, &server.url("/fast"));
        }
        wait_for(&mut client, 2..=6).await;
        assert!(server.connection_count.get() <= 6);

        // Every connection is idle again, so these need none of their own.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let connections = server.connection_count.get();
        for request_id in 7..=9 {
            start(&client, request_id, &server.url("/fast"));
        }
        wait_for(&mut client, 7..=9).await;
        assert_eq!(server.connection_count.get(), connections);
    });
}

// A waiting request that is stopped gives up its place, and the connection made for it serves the next request.
#[test]
fn a_request_stopped_while_it_waits_for_an_http1_connection_leaves_none_behind() {
    run_test(default_options(), async |mut service| {
        let server = KeepAliveServer::start().await;
        let mut client = service.connect_client(RequestServer_SiteBinding::Unrestricted).await;

        start(&client, 1, &server.url("/first"));
        wait_for(&mut client, [1]).await;

        start(&client, 2, &server.url("/slow"));
        start(&client, 3, &server.url("/fast"));
        client.post(request_server::messages::StopRequest { request_id: 3 });
        tokio::time::sleep(Duration::from_millis(50)).await;

        start(&client, 4, &server.url("/fast"));
        wait_for(&mut client, [2, 4]).await;
        assert_eq!(server.connection_count.get(), 2);
    });
}
