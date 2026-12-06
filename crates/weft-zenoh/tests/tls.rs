// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Mutual TLS between Zenoh sessions (T5): peers with certificates from the tenant's CA talk,
//! a peer with a certificate from another CA does not, and plain TCP cannot sneak in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use weft_transport::{Key, Transport};
use weft_zenoh::{Mode, Tls, ZenohConfig, ZenohTransport};

/// A CA and the files of the nodes it issues certificates to.
struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
}

impl Ca {
    fn new(name: &str) -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let pem = params.self_signed(&key).unwrap().pem();
        Ca {
            issuer: Issuer::new(params, key),
            pem,
        }
    }

    /// Writes `<dir>/<node>.{crt,key}` and `<dir>/ca.crt` for a node reachable as 127.0.0.1.
    fn node(&self, dir: &Path, node: &str) -> Tls {
        std::fs::create_dir_all(dir).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params =
            CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, node);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let path = |name: &str| -> PathBuf { dir.join(name) };
        std::fs::write(path("ca.crt"), &self.pem).unwrap();
        std::fs::write(path(&format!("{node}.crt")), cert.pem()).unwrap();
        std::fs::write(path(&format!("{node}.key")), key.serialize_pem()).unwrap();
        Tls {
            ca: path("ca.crt"),
            certificate: path(&format!("{node}.crt")),
            key: path(&format!("{node}.key")),
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(tls: Tls, listen: Option<u16>, connect: Option<u16>) -> ZenohConfig {
    let endpoint = |p: Option<u16>| {
        p.map(|p| vec![format!("tls/127.0.0.1:{p}")])
            .unwrap_or_default()
    };
    ZenohConfig {
        mode: Mode::Peer,
        listen: endpoint(listen),
        connect: endpoint(connect),
        multicast_scouting: false,
        tls: Some(tls),
    }
}

/// Whether `rx` gets `payload` from `tx` on `key` within `attempts` tries (other messages,
/// such as copies from earlier checks, are skipped).
async fn reaches(
    tx: &ZenohTransport,
    rx: &ZenohTransport,
    key: &Key,
    payload: &[u8],
    attempts: u32,
) -> bool {
    for _ in 0..attempts {
        let _ = tx.publish(key, payload).await;
        while let Ok(Ok((k, p))) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
        {
            if k == *key && p == payload {
                return true;
            }
        }
    }
    false
}

/// @relation(AGT-032, scope=function)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_peers_of_the_same_ca_talk() {
    let dir = std::env::temp_dir().join(format!("weft-zenoh-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tenant = Ca::new("acme nodes");
    let other = Ca::new("someone else");
    let key = Key::new("weft/acme/sync/all").unwrap();
    let port = free_port();

    let gateway = ZenohTransport::open(
        &config(tenant.node(&dir.join("gw"), "gateway"), Some(port), None),
        std::slice::from_ref(&key),
        &[],
    )
    .await
    .unwrap();
    let device = ZenohTransport::open(
        &config(tenant.node(&dir.join("dev"), "device"), None, Some(port)),
        std::slice::from_ref(&key),
        &[],
    )
    .await
    .unwrap();
    assert!(
        reaches(&gateway, &device, &key, b"gw to dev", 100).await,
        "same CA: no link"
    );
    assert!(
        reaches(&device, &gateway, &key, b"dev to gw", 100).await,
        "same CA: no link back"
    );

    // A certificate from another CA: the handshake fails both ways, nothing is delivered.
    let intruder = ZenohTransport::open(
        &config(other.node(&dir.join("x"), "intruder"), None, Some(port)),
        std::slice::from_ref(&key),
        &[],
    )
    .await
    .unwrap();
    assert!(
        !reaches(&gateway, &intruder, &key, b"gw to intruder", 20).await,
        "foreign CA received"
    );
    assert!(
        !reaches(&intruder, &gateway, &key, b"intruder to gw", 20).await,
        "foreign CA was heard"
    );
}

/// With TLS configured, a plain TCP endpoint is a configuration error, not a quiet downgrade.
/// @relation(AGT-032, scope=function)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_refuses_plain_endpoints() {
    let dir = std::env::temp_dir().join(format!("weft-zenoh-plain-{}", std::process::id()));
    let tls = Ca::new("acme nodes").node(&dir, "node");
    let mut cfg = config(tls, Some(free_port()), None);
    cfg.connect = vec!["tcp/127.0.0.1:7447".into()];
    let err = ZenohTransport::open(&cfg, &[], &[])
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("must be tls/"), "{err}");

    cfg.connect.clear();
    if let Some(tls) = cfg.tls.as_mut() {
        tls.key = dir.join("missing.key");
    }
    let err = ZenohTransport::open(&cfg, &[], &[])
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("is missing"), "{err}");
}
