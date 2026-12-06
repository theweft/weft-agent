// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The network process (`weft-agent sync`, weft-design docs/20 §1, docs/15 §3.2): document sync
//! over a transport, separate from the decider.
//!
//! It holds no keys and decides nothing. It talks to the decider through files only:
//!
//! - **In:** documents that arrive over the network go to the **network inbox**, one file per
//!   document named after its digest, written atomically. The decider scans it like a USB stick
//!   (`--inbox`), verifies and stores what it accepts.
//! - **Out:** the decider's `report.json` says which documents are **shareable** (verified) and
//!   which are **quarantined** (can never be valid). Only shareable ones are advertised, served
//!   and forwarded, with their bytes read from the decider's document store; quarantined ones are
//!   dropped and never accepted again. A forged document therefore never spreads, whichever
//!   path it came by.
//!
//! Network inbox files are deleted once the decider has stored or quarantined them. The process
//! needs read access to the decider's state directory and write access to the network inbox,
//! nothing else.
//!
//! **Reported state** (docs/15 §3.1): the decider's report goes out on
//! `weft/{tenant}/{node}/state/reported` when it changes, and at least every
//! [`REPORT_HEARTBEAT`]. A node that collects reports (a gateway, site services) stores the latest
//! one per node as `<dir>/<node>.json`. Reports are unsigned and informational: until transport
//! ACLs (T6) bind keys to identities, any authenticated node could publish under another name.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use weft_decider::{StdFs, write_atomic};
use weft_sync::{Limits, Message, Outgoing, Sync, Target};
use weft_transport::{Key, KeyPattern, MAX_SEGMENT, Transport, TransportError};

use crate::storage::scan_inbox;
use crate::{NodeError, hex, sync_keys};

/// Files the sync process shares with the decider.
#[derive(Clone, Debug)]
pub struct SyncPaths {
    /// The decider's document store (read).
    pub documents: PathBuf,
    /// The decider's `report.json` (read).
    pub report: PathBuf,
    /// The network inbox (written; the decider reads it).
    pub inbox: PathBuf,
    /// Where to store other nodes' reports, if this node collects them.
    pub reports: Option<PathBuf>,
}

/// The report is published at least this often, so a collector that started later or lost a
/// message catches up.
pub const REPORT_HEARTBEAT: Duration = Duration::from_secs(60);

/// What the decider's report says about documents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdicts {
    /// Verified: may be shared.
    pub shareable: Vec<[u8; 32]>,
    /// Never valid: drop.
    pub quarantined: Vec<[u8; 32]>,
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = s.get(i * 2..i * 2 + 2)?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// The verdicts in a decider report (`shareable` and `quarantined`, hex digests). A missing or
/// unreadable report means "nothing verified yet".
///
/// @relation(AGT-031, scope=function)
pub fn verdicts(report: &[u8]) -> Verdicts {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(report) else {
        return Verdicts::default();
    };
    let list = |name: &str| -> Vec<[u8; 32]> {
        json.get(name)
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().and_then(unhex))
                    .collect()
            })
            .unwrap_or_default()
    };
    Verdicts {
        shareable: list("shareable"),
        quarantined: list("quarantined"),
    }
}

/// Settings of the sync process.
#[derive(Clone, Debug)]
pub struct SyncConfig {
    /// This node's name (a key segment).
    pub name: String,
    /// The tenant (a key segment).
    pub tenant: String,
    /// How often to re-read the decider's verdicts and publish a summary.
    pub interval: Duration,
    /// Sync limits.
    pub limits: Limits,
}

/// The network process: sync over `transport`, verdicts from the decider's files.
pub struct SyncProcess<T> {
    config: SyncConfig,
    paths: SyncPaths,
    transport: T,
    sync: Sync,
    /// Digests whose network inbox file was written and not yet cleaned up.
    delivered: BTreeSet<[u8; 32]>,
    /// The report last published and when.
    published: Option<([u8; 32], tokio::time::Instant)>,
}

impl<T: Transport> SyncProcess<T> {
    /// A sync process. Call [`SyncProcess::run`].
    pub fn new(config: SyncConfig, paths: SyncPaths, transport: T) -> Self {
        let sync = Sync::new(&config.name, config.limits);
        Self {
            config,
            paths,
            transport,
            sync,
            delivered: BTreeSet::new(),
            published: None,
        }
    }

    /// The pattern of other nodes' reports, when this node collects them.
    ///
    /// # Errors
    ///
    /// [`NodeError::Key`] if the tenant is not a valid key segment.
    pub fn patterns(config: &SyncConfig, paths: &SyncPaths) -> Result<Vec<KeyPattern>, NodeError> {
        if paths.reports.is_none() {
            return Ok(Vec::new());
        }
        let pattern = KeyPattern::new(&format!("weft/{}/*/state/reported", config.tenant))
            .map_err(NodeError::Key)?;
        Ok(vec![pattern])
    }

    fn report_key(&self) -> Option<Key> {
        Key::new(&format!(
            "weft/{}/{}/state/reported",
            self.config.tenant, self.config.name
        ))
        .ok()
    }

    /// Publishes the decider's report (compact JSON) when it changed or the heartbeat is due.
    ///
    /// @relation(AGT-033, scope=function)
    async fn publish_report(&mut self, report: &[u8]) -> Result<(), NodeError> {
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(report) else {
            return Ok(());
        };
        let compact = json.to_string().into_bytes();
        let digest = weft_verifier::crypto::sha256(&compact);
        let now = tokio::time::Instant::now();
        let due = match self.published {
            Some((last, at)) => last != digest || now.duration_since(at) >= REPORT_HEARTBEAT,
            None => true,
        };
        let Some(key) = self.report_key() else {
            return Ok(());
        };
        if !due {
            return Ok(());
        }
        match self.transport.publish(&key, &compact).await {
            Ok(()) => self.published = Some((digest, now)),
            Err(e @ TransportError::Closed) => return Err(NodeError::Transport(e)),
            Err(e) => eprintln!("weft-agent sync: publishing the report: {e}"),
        }
        Ok(())
    }

    /// Stores another node's report, when this node collects them: only a JSON object, under
    /// the node name from the key.
    ///
    /// @relation(AGT-033, scope=function)
    fn collect(&self, key: &Key, payload: &[u8]) {
        let Some(dir) = &self.paths.reports else {
            return;
        };
        let mut segments = key.as_str().split('/');
        let (Some("weft"), Some(_tenant), Some(node)) =
            (segments.next(), segments.next(), segments.next())
        else {
            return;
        };
        if node == self.config.name || node.len() > MAX_SEGMENT {
            return;
        }
        let is_object =
            serde_json::from_slice::<serde_json::Value>(payload).is_ok_and(|v| v.is_object());
        if !is_object {
            return;
        }
        let path = dir.join(format!("{node}.json"));
        if let Err(e) =
            std::fs::create_dir_all(dir).and_then(|()| write_atomic(&StdFs, &path, payload))
        {
            eprintln!("weft-agent sync: {}: {e}", path.display());
        }
    }

    /// The keys this process must be subscribed to: `weft/{tenant}/sync/all` and
    /// `weft/{tenant}/sync/to/{name}`.
    ///
    /// # Errors
    ///
    /// [`NodeError::Key`] if the name or tenant is not a valid key segment.
    pub fn keys(config: &SyncConfig) -> Result<[Key; 2], NodeError> {
        let (all, to) = sync_keys(&config.tenant, &config.name).map_err(NodeError::Key)?;
        Ok([all, to])
    }

    async fn send(&self, outgoing: Vec<Outgoing>) -> Result<(), NodeError> {
        for out in outgoing {
            let key = match &out.target {
                Target::All => Key::new(&format!("weft/{}/sync/all", self.config.tenant)),
                Target::Node(node) => {
                    Key::new(&format!("weft/{}/sync/to/{node}", self.config.tenant))
                }
            };
            let Ok(key) = key else { continue };
            match self.transport.publish(&key, &out.message.encode()).await {
                Ok(()) | Err(TransportError::Io(_) | TransportError::TooLarge) => {}
                Err(e @ TransportError::Closed) => return Err(NodeError::Transport(e)),
            }
        }
        Ok(())
    }

    fn inbox_file(&self, digest: &[u8; 32]) -> PathBuf {
        self.paths.inbox.join(format!("{}.cose", hex(digest)))
    }

    /// Hands newly received documents to the decider.
    fn deliver(&mut self, new: &[[u8; 32]]) {
        for digest in new {
            if let Some(bytes) = self.sync.get(digest) {
                let path = self.inbox_file(digest);
                match write_atomic(&StdFs, &path, bytes) {
                    Ok(()) => {
                        self.delivered.insert(*digest);
                    }
                    Err(e) => eprintln!("weft-agent sync: {}: {e}", path.display()),
                }
            }
        }
    }

    /// Re-reads the decider's store and verdicts: shares what it verified, drops what it
    /// quarantined, removes inbox files it has dealt with, and forwards newly shared documents.
    ///
    /// @relation(AGT-031, scope=function)
    async fn refresh(&mut self) -> Result<(), NodeError> {
        let max = self.config.limits.max_document;
        let stored = scan_inbox(&StdFs, &self.paths.documents, max).unwrap_or_default();
        let mut stored_digests = BTreeSet::new();
        for bytes in stored {
            stored_digests.insert(weft_verifier::crypto::sha256(&bytes));
            self.sync.insert(bytes);
        }
        let report = std::fs::read(&self.paths.report).unwrap_or_default();
        self.publish_report(&report).await?;
        let v = verdicts(&report);
        self.sync.quarantine(&v.quarantined);
        let forward = self.sync.promote(&v.shareable);
        // The decider has these now (stored) or never will (quarantined).
        let quarantined: BTreeSet<[u8; 32]> = v.quarantined.iter().copied().collect();
        let done: Vec<[u8; 32]> = self
            .delivered
            .iter()
            .filter(|d| stored_digests.contains(*d) || quarantined.contains(*d))
            .copied()
            .collect();
        for digest in done {
            let path = self.inbox_file(&digest);
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    self.delivered.remove(&digest);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.delivered.remove(&digest);
                }
                Err(e) => eprintln!("weft-agent sync: {}: {e}", path.display()),
            }
        }
        self.send(forward).await
    }

    /// Runs until the transport closes.
    ///
    /// # Errors
    ///
    /// [`NodeError`] when the transport closes or the keys are invalid.
    ///
    /// @relation(AGT-031, scope=function)
    pub async fn run(mut self) -> Result<(), NodeError> {
        Self::keys(&self.config)?;
        let reports = Self::patterns(&self.config, &self.paths)?;
        std::fs::create_dir_all(&self.paths.inbox).map_err(|e| {
            NodeError::Transport(TransportError::Io(format!(
                "{}: {e}",
                self.paths.inbox.display()
            )))
        })?;
        // Inbox files left by an earlier run: the decider deals with them like any others.
        for path in files_in(&self.paths.inbox) {
            if let Some(d) = path.file_stem().and_then(|s| s.to_str()).and_then(unhex) {
                self.delivered.insert(d);
            }
        }
        self.refresh().await?;
        let mut tick = tokio::time::interval(self.config.interval);
        loop {
            tokio::select! {
                biased;
                received = self.transport.recv() => match received {
                    Ok((key, payload)) if reports.iter().any(|p| p.matches(&key)) => {
                        self.collect(&key, &payload);
                    }
                    Ok((_, payload)) => {
                        if let Some(message) = Message::decode(&payload, &self.config.limits) {
                            let (replies, new) = self.sync.on_message(message);
                            self.deliver(&new);
                            self.send(replies).await?;
                        }
                    }
                    Err(e @ TransportError::Closed) => return Err(NodeError::Transport(e)),
                    Err(_) => {}
                },
                _ = tick.tick() => {
                    self.refresh().await?;
                    self.send(vec![self.sync.summary()]).await?;
                }
            }
        }
    }
}

/// Regular files in a directory (missing: none).
fn files_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}
