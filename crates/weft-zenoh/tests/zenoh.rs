// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Two real Zenoh sessions over TCP on localhost.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::time::Duration;

use weft_transport::{Key, MAX_PAYLOAD, Transport, TransportError};
use weft_zenoh::{Mode, ZenohConfig, ZenohTransport};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn peer(listen: Option<u16>, connect: Option<u16>) -> ZenohConfig {
    ZenohConfig {
        mode: Mode::Peer,
        listen: listen
            .map(|p| vec![format!("tcp/127.0.0.1:{p}")])
            .unwrap_or_default(),
        connect: connect
            .map(|p| vec![format!("tcp/127.0.0.1:{p}")])
            .unwrap_or_default(),
        multicast_scouting: false,
        tls: None,
    }
}

/// Publishes until `rx` receives a message on `key` (the link takes a moment; copies from
/// earlier attempts and other keys are skipped), then returns its payload.
async fn deliver(tx: &ZenohTransport, rx: &ZenohTransport, key: &Key, payload: &[u8]) -> Vec<u8> {
    for _ in 0..100 {
        tx.publish(key, payload).await.unwrap();
        while let Ok(got) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            let (k, p) = got.unwrap();
            if k == *key && p == payload {
                return p;
            }
        }
    }
    panic!("nothing arrived on {key}");
}

/// Messages on subscribed keys (and below them) arrive; others do not; oversized payloads are
/// refused; a closed session reports closed.
/// @relation(AGT-030, scope=function)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribed_keys_arrive_others_do_not() {
    let port = free_port();
    let all = Key::new("weft/acme/sync/all").unwrap();
    let to_b = Key::new("weft/acme/sync/to/b").unwrap();
    let a = ZenohTransport::open(&peer(Some(port), None), std::slice::from_ref(&all), &[])
        .await
        .unwrap();
    let b = ZenohTransport::open(&peer(None, Some(port)), &[all.clone(), to_b.clone()], &[])
        .await
        .unwrap();
    assert_ne!(a.id(), b.id());

    assert_eq!(deliver(&a, &b, &all, b"summary").await, b"summary");
    let below = Key::new("weft/acme/sync/to/b/x").unwrap();
    assert_eq!(deliver(&a, &b, &below, b"below").await, b"below");

    // Not subscribed by a: never delivered there, while a later message is.
    let other = Key::new("weft/other/sync/all").unwrap();
    b.publish(&other, b"elsewhere").await.unwrap();
    assert_eq!(deliver(&b, &a, &all, b"from b").await, b"from b");
    while let Ok(got) = tokio::time::timeout(Duration::from_millis(300), a.recv()).await {
        assert_ne!(
            got.unwrap().0,
            other,
            "a received a key it did not subscribe to"
        );
    }

    let big = vec![0; MAX_PAYLOAD + 1];
    assert_eq!(a.publish(&all, &big).await, Err(TransportError::TooLarge));

    a.close();
    assert_eq!(a.publish(&all, b"x").await, Err(TransportError::Closed));
}
