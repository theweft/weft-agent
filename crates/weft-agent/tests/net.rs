// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `weft-agent sync` processes over real Zenoh, with directories standing in for the deciders:
//! only documents the decider reported as shareable spread, and the network inbox is cleaned up
//! once the receiving decider stored them.
#![cfg(feature = "zenoh")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{config, deployment, key, sign};
use weft_agent::hex;
use weft_agent::net::{SyncConfig, SyncPaths, SyncProcess, verdicts};
use weft_verifier::cbor::Value;
use weft_verifier::crypto::sha256;
use weft_zenoh::{Mode, ZenohConfig, ZenohTransport};

struct Node {
    dir: PathBuf,
}

impl Node {
    fn new(name: &str) -> Node {
        let dir = std::env::temp_dir().join(format!("weft-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["documents", "outbox", "net-inbox"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        Node { dir }
    }

    /// The decider stored `doc` (as the offline agent does: named by digest).
    fn store(&self, doc: &[u8]) {
        std::fs::write(self.dir.join("documents").join(hex(&sha256(doc))), doc).unwrap();
    }

    /// The decider's report: these are shareable, these quarantined.
    fn report(&self, shareable: &[&[u8]], quarantined: &[&[u8]]) {
        let hexes = |docs: &[&[u8]]| docs.iter().map(|d| hex(&sha256(d))).collect::<Vec<_>>();
        let json = serde_json::json!({
            "shareable": hexes(shareable),
            "quarantined": hexes(quarantined),
        });
        std::fs::write(self.dir.join("outbox/report.json"), json.to_string()).unwrap();
    }

    fn paths(&self) -> SyncPaths {
        SyncPaths {
            documents: self.dir.join("documents"),
            report: self.dir.join("outbox/report.json"),
            inbox: self.dir.join("net-inbox"),
            // Every test node collects; a node never stores its own report.
            reports: Some(self.dir.join("reports")),
        }
    }

    fn inbox(&self) -> BTreeSet<String> {
        files(&self.dir.join("net-inbox"))
    }
}

fn files(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start(node: &Node, name: &str, listen: Option<u16>, connect: Option<u16>) {
    let config = SyncConfig {
        name: name.into(),
        tenant: "acme".into(),
        interval: Duration::from_millis(200),
        limits: weft_sync::Limits::DEFAULT,
    };
    let keys = SyncProcess::<ZenohTransport>::keys(&config).unwrap();
    let patterns = SyncProcess::<ZenohTransport>::patterns(&config, &node.paths()).unwrap();
    let endpoint = |p: Option<u16>| {
        p.map(|p| vec![format!("tcp/127.0.0.1:{p}")])
            .unwrap_or_default()
    };
    let transport = ZenohTransport::open(
        &ZenohConfig {
            mode: Mode::Peer,
            listen: endpoint(listen),
            connect: endpoint(connect),
            multicast_scouting: false,
            tls: None,
        },
        &keys,
        &patterns,
    )
    .await
    .unwrap();
    let process = SyncProcess::new(config, node.paths(), transport);
    tokio::spawn(async move {
        let _ = process.run().await;
    });
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..150 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// @relation(AGT-031, AGT-033, scope=function)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_verified_documents_spread_and_the_inbox_is_cleaned() {
    let root = key(1);
    let fleet = sign(
        &root,
        &config(10, &[], 1, Value::map([("rate", Value::Int(5))]), 2),
    );
    let deploy = sign(&root, &deployment(1, [0xa1; 32]));
    let mut forged = sign(
        &root,
        &config(10, &[], 2, Value::map([("rate", Value::Int(99))]), 3),
    );
    let last = forged.len() - 1;
    forged[last] ^= 1;

    // The gateway's decider stored three documents but verified only two.
    let gateway = Node::new("gateway");
    for doc in [&fleet, &deploy, &forged] {
        gateway.store(doc);
    }
    gateway.report(&[&fleet, &deploy], &[]);
    let device = Node::new("device");

    let port = free_port();
    start(&gateway, "gateway", Some(port), None).await;
    start(&device, "device", None, Some(port)).await;

    let want: BTreeSet<String> = [&fleet, &deploy]
        .iter()
        .map(|d| format!("{}.cose", hex(&sha256(d))))
        .collect();
    wait_for("the verified documents", || device.inbox() == want).await;
    // Only these, never the forged one, also after more rounds.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(device.inbox(), want);
    for name in &want {
        let bytes = std::fs::read(device.dir.join("net-inbox").join(name)).unwrap();
        assert_eq!(format!("{}.cose", hex(&sha256(&bytes))), *name);
    }

    // The device's decider stores and verifies them: the inbox empties.
    device.store(&fleet);
    device.store(&deploy);
    device.report(&[&fleet, &deploy], &[]);
    wait_for("the inbox to be cleaned", || device.inbox().is_empty()).await;

    // Reported state: the device's latest report reaches the gateway; nobody stores its own.
    let reports = gateway.dir.join("reports");
    let device_report = || -> Option<serde_json::Value> {
        serde_json::from_slice(&std::fs::read(reports.join("device.json")).ok()?).ok()
    };
    wait_for("the device's report at the gateway", || {
        device_report().is_some_and(|r| r["shareable"].as_array().is_some_and(|s| s.len() == 2))
    })
    .await;
    assert!(!reports.join("gateway.json").exists());
    assert!(!device.dir.join("reports/device.json").exists());
}

#[test]
fn verdicts_are_read_from_the_report() {
    let d = [0xab; 32];
    let report = serde_json::json!({
        "shareable": [hex(&d), "not hex", "ab"],
        "quarantined": [hex(&[1; 32])],
    });
    let v = verdicts(report.to_string().as_bytes());
    assert_eq!(v.shareable, vec![d]);
    assert_eq!(v.quarantined, vec![[1; 32]]);
    assert_eq!(verdicts(b"{broken"), weft_agent::net::Verdicts::default());
}
