// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! weft's [`Transport`] over Zenoh, the reference pub/sub transport (weft-design docs/04,
//! docs/15).
//!
//! - **Keys:** weft keys (`/`-separated `[a-z0-9_-]` segments) are valid Zenoh key expressions
//!   as they are; no mapping.
//! - **Delivery:** best effort (T3). Received samples go into a bounded queue; when it is full,
//!   new samples are dropped, as the contract allows. Everything that must hold end to end is
//!   weft's (document sync, signatures).
//! - **Untrusted input:** samples on keys that are not valid weft keys, or larger than
//!   [`MAX_PAYLOAD`], are dropped before anyone sees them.
//! - **Links:** TCP and TLS only (`tcp/host:port`, `tls/host:port`). Peers are not
//!   authenticated yet (T5, mutual TLS, is next); trust never depends on the link.

use std::fmt;

use tokio::sync::{Mutex, mpsc};
use weft_transport::{Key, MAX_PAYLOAD, Transport, TransportError};
use zenoh::Wait as _;

/// Messages queued for [`Transport::recv`]; more are dropped (best effort).
pub const QUEUE: usize = 1024;

/// How this node joins the Zenoh network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Talks to other peers directly (and through routers).
    Peer,
    /// Talks only through one router or peer it connects to.
    Client,
    /// Routes for others (a gateway or site services).
    Router,
}

impl Mode {
    fn as_str(&self) -> &'static str {
        match self {
            Mode::Peer => "peer",
            Mode::Client => "client",
            Mode::Router => "router",
        }
    }
}

/// Zenoh settings the agent exposes.
#[derive(Clone, Debug)]
pub struct ZenohConfig {
    /// Peer, client or router.
    pub mode: Mode,
    /// Endpoints to listen on, e.g. `tcp/0.0.0.0:7447`.
    pub listen: Vec<String>,
    /// Endpoints to connect to, e.g. `tcp/gateway:7447`.
    pub connect: Vec<String>,
    /// Find peers by multicast on the local network (off: only the endpoints above).
    pub multicast_scouting: bool,
}

/// Why the transport could not start.
#[derive(Debug)]
pub struct OpenError(String);

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zenoh: {}", self.0)
    }
}

impl std::error::Error for OpenError {}

fn json_strings(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    format!("[{}]", quoted.join(","))
}

impl ZenohConfig {
    fn to_zenoh(&self) -> Result<zenoh::Config, OpenError> {
        let mut config = zenoh::Config::default();
        let set = |c: &mut zenoh::Config, key: &str, value: String| {
            c.insert_json5(key, &value)
                .map_err(|e| OpenError(format!("{key}: {e}")))
        };
        set(&mut config, "mode", format!("\"{}\"", self.mode.as_str()))?;
        set(&mut config, "listen/endpoints", json_strings(&self.listen))?;
        set(
            &mut config,
            "connect/endpoints",
            json_strings(&self.connect),
        )?;
        set(
            &mut config,
            "scouting/multicast/enabled",
            self.multicast_scouting.to_string(),
        )?;
        // No compression: Zenoh's LZ4 decoder (lz4_flex 0.10) has an open advisory
        // (RUSTSEC-2026-0041); without it no peer can make this node decompress anything.
        set(
            &mut config,
            "transport/unicast/compression/enabled",
            "false".into(),
        )?;
        Ok(config)
    }
}

/// A Zenoh session subscribed to a fixed set of keys.
pub struct ZenohTransport {
    session: zenoh::Session,
    received: Mutex<mpsc::Receiver<(Key, Vec<u8>)>>,
    // Kept alive: dropping a subscriber undeclares it.
    _subscribers: Vec<zenoh::pubsub::Subscriber<()>>,
}

impl ZenohTransport {
    /// Opens a session and subscribes to `keys` (each with everything below it).
    ///
    /// # Errors
    ///
    /// [`OpenError`] if the configuration is invalid or the session cannot start (for example
    /// the listen port is taken).
    ///
    /// @relation(AGT-030, scope=function)
    pub async fn open(config: &ZenohConfig, keys: &[Key]) -> Result<Self, OpenError> {
        let session = zenoh::open(config.to_zenoh()?)
            .await
            .map_err(|e| OpenError(e.to_string()))?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let mut subscribers = Vec::new();
        for key in keys {
            for expr in [key.as_str().to_owned(), format!("{key}/**")] {
                let tx = tx.clone();
                let subscriber = session
                    .declare_subscriber(expr)
                    .callback(move |sample| {
                        let Ok(key) = Key::new(sample.key_expr().as_str()) else {
                            return;
                        };
                        let payload = sample.payload().to_bytes();
                        if payload.len() > MAX_PAYLOAD {
                            return;
                        }
                        // Full: dropped, as best effort allows.
                        let _ = tx.try_send((key, payload.into_owned()));
                    })
                    .await
                    .map_err(|e| OpenError(e.to_string()))?;
                subscribers.push(subscriber);
            }
        }
        Ok(Self {
            session,
            received: Mutex::new(rx),
            _subscribers: subscribers,
        })
    }

    /// This session's Zenoh id, for logs.
    pub fn id(&self) -> String {
        self.session.zid().to_string()
    }

    /// Closes the session; [`Transport::recv`] then reports [`TransportError::Closed`] once the
    /// queue is empty.
    pub fn close(&self) {
        let _ = self.session.close().wait();
    }
}

impl Transport for ZenohTransport {
    /// @relation(AGT-030, scope=function)
    async fn publish(&self, key: &Key, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(TransportError::TooLarge);
        }
        if self.session.is_closed() {
            return Err(TransportError::Closed);
        }
        self.session
            .put(key.as_str(), payload.to_vec())
            .await
            .map_err(|e| TransportError::Io(e.to_string()))
    }

    async fn recv(&self) -> Result<(Key, Vec<u8>), TransportError> {
        let mut received = self.received.lock().await;
        if self.session.is_closed() {
            return received.try_recv().map_err(|_| TransportError::Closed);
        }
        received.recv().await.ok_or(TransportError::Closed)
    }
}
