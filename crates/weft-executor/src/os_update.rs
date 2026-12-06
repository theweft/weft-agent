// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! OS updates on A/B devices (weft-design docs/24 §3.3 to §3.6): install into the inactive slot,
//! activate (reboot), check health on the new slot, then confirm or reject.
//!
//! Every phase is saved **before** the action it announces (SYS-007), so after a power cut the
//! updater knows what it may have been doing and asks the bootloader what actually happened:
//!
//! Writing the inactive slot and arming it for the next boot are separate steps: a power cut
//! while an update waits for its activation gate must not boot it.
//!
//! | Saved phase | Boot state | Meaning | Next |
//! |---|---|---|---|
//! | `Installing` | any | install may be incomplete | install again (inactive slot only) |
//! | `Installed` | any | slot written, not armed | activate (gate, arm, reboot) |
//! | `Activating` | `Idle` | not armed yet | arm, reboot |
//! | `Activating` | `Pending` | armed, the reboot did not happen | reboot |
//! | `Activating`/`Testing` | `Testing` | running the new slot, unconfirmed | health check |
//! | `Testing` | `Idle` | confirmed, but the phase was not saved | `Confirmed` |
//! | any of the three | `FellBack` | the bootloader went back to the old slot | `RolledBack` |
//! | `Rejected` | `Testing`/`Pending` | the reject did not take effect yet | reject, reboot |
//! | `Rejected` | `Idle` | the bootloader fell back and cleared its state | `RolledBack` |
//!
//! The bootloader is the last line: a new slot that hangs before weft runs is never confirmed,
//! and the bootloader's boot counter falls back on its own.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use weft_decider::{ExecError, FileStore, Fs, StateStore};
use weft_verifier::cbor::{self, Limits, Value};

use crate::artifacts::{ArtifactError, ArtifactStore, FreeSpace};
use crate::gates::{GateEnv, Policy};
use crate::{Digest, hex};

/// What the bootloader says about updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootState {
    /// No update armed or running (`SWUpdate` update state `ok`).
    Idle,
    /// The inactive slot is armed for the next boot (`installed`).
    Pending,
    /// Running the new slot, not confirmed yet (`testing`).
    Testing,
    /// The bootloader went back to the previous slot (`failed`).
    FellBack,
}

/// An A/B update tool (`SWUpdate` first). Errors are plain messages; the updater records them.
pub trait OsBackend {
    /// Writes the artifact at `artifact` to the inactive slot, without arming it, and clears
    /// the state a previous update left ([`BootState::Idle`]). Returns once that is durable.
    /// Never touches the running slot, so repeating it is safe.
    ///
    /// # Errors
    ///
    /// The tool's error.
    fn install(&mut self, artifact: &std::path::Path) -> Result<(), String>;

    /// Arms the written slot for the next boot ([`BootState::Pending`]).
    ///
    /// # Errors
    ///
    /// When the bootloader state cannot be written.
    fn arm(&mut self) -> Result<(), String>;

    /// What the bootloader says.
    ///
    /// # Errors
    ///
    /// When the bootloader state cannot be read.
    fn boot_state(&self) -> Result<BootState, String>;

    /// Makes the running (new) slot permanent.
    ///
    /// # Errors
    ///
    /// When the bootloader state cannot be written.
    fn confirm(&mut self) -> Result<(), String>;

    /// Gives up the running (new) slot: the next boot goes back to the previous one.
    ///
    /// # Errors
    ///
    /// When the bootloader state cannot be written.
    fn reject(&mut self) -> Result<(), String>;
}

/// The device around the updater: reboots, the health check, and what activation gates look at.
pub trait Host: GateEnv {
    /// Requests a reboot. The process may end at any point after this.
    fn reboot(&mut self);

    /// Checks that the running system works (weft itself, required units, a local command),
    /// within the configured time.
    ///
    /// # Errors
    ///
    /// What failed.
    fn health_check(&mut self) -> Result<(), String>;
}

/// Where an update of one component stands. Saved before the action it announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Writing the inactive slot.
    Installing,
    /// Slot written, not armed; waiting for the activation gate.
    Installed,
    /// Reboot requested.
    Activating,
    /// Running the new slot; health check under way.
    Testing,
    /// Running the new slot, confirmed. Final.
    Confirmed,
    /// Health check failed; giving up the new slot.
    Rejected,
    /// Back on the previous slot. Final; not retried.
    RolledBack,
    /// The install itself failed. Final; not retried.
    Failed,
}

impl Phase {
    const ALL: [(Self, &'static str); 8] = [
        (Self::Installing, "installing"),
        (Self::Installed, "installed"),
        (Self::Activating, "activating"),
        (Self::Testing, "testing"),
        (Self::Confirmed, "confirmed"),
        (Self::Rejected, "rejected"),
        (Self::RolledBack, "rolled-back"),
        (Self::Failed, "failed"),
    ];

    /// The phase's name in the saved state and the report.
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(p, _)| *p == self)
            .map_or("unknown", |(_, n)| n)
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, n)| *n == name).map(|(p, _)| *p)
    }

    /// Whether the update has ended (no further action without a new artifact).
    pub fn is_final(self) -> bool {
        matches!(self, Self::Confirmed | Self::RolledBack | Self::Failed)
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The update of one component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The artifact being installed.
    pub artifact: Digest,
    /// Where it stands.
    pub phase: Phase,
    /// Why it failed or was rejected.
    pub error: Option<String>,
}

/// What an [`OsUpdater::install`] call achieved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The artifact runs and is confirmed.
    Confirmed,
    /// A reboot was requested; the update continues after it ([`OsUpdater::resume`]).
    Rebooting,
    /// Written to the inactive slot; the activation gate is closed, for this reason. Calling
    /// [`OsUpdater::install`] again checks it again.
    Waiting(String),
}

fn encode(records: &BTreeMap<String, Record>) -> Vec<u8> {
    let entries = records
        .iter()
        .map(|(component, r)| {
            let mut fields = vec![
                (Value::text("artifact"), Value::Bytes(r.artifact.to_vec())),
                (Value::text("phase"), Value::text(r.phase.name())),
            ];
            if let Some(e) = &r.error {
                fields.push((Value::text("error"), Value::text(e)));
            }
            (Value::text(component), Value::Map(fields))
        })
        .collect();
    cbor::encode(&Value::Map(entries)).unwrap_or_default()
}

fn decode(bytes: &[u8]) -> Option<BTreeMap<String, Record>> {
    let Value::Map(entries) = cbor::decode(bytes, &Limits::DEFAULT).ok()? else {
        return None;
    };
    entries
        .iter()
        .map(|(k, v)| {
            let record = Record {
                artifact: <Digest>::try_from(v.get("artifact")?.as_bytes()?).ok()?,
                phase: Phase::parse(v.get("phase")?.as_text()?)?,
                error: match v.get("error") {
                    Some(e) => Some(e.as_text()?.to_owned()),
                    None => None,
                },
            };
            Some((k.as_text()?.to_owned(), record))
        })
        .collect()
}

fn err(context: &str, e: impl fmt::Display) -> ExecError {
    ExecError::retry(format!("{context}: {e}"))
}

/// OS updates through an [`OsBackend`], persisted in a [`FileStore`].
pub struct OsUpdater<F, B, H> {
    store: FileStore<F>,
    artifacts: ArtifactStore<F>,
    backend: B,
    host: H,
    records: BTreeMap<String, Record>,
}

impl<F, B, H> fmt::Debug for OsUpdater<F, B, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsUpdater")
            .field("records", &self.records)
            .finish_non_exhaustive()
    }
}

impl<F: Fs + FreeSpace + Clone, B: OsBackend, H: Host> OsUpdater<F, B, H> {
    /// Loads the saved records from `state` (a [`FileStore`] file).
    ///
    /// # Errors
    ///
    /// When the saved state cannot be read or is damaged: acting without it could confirm an
    /// update that was never checked.
    pub fn open(
        fs: F,
        state: impl Into<PathBuf>,
        artifacts: ArtifactStore<F>,
        backend: B,
        host: H,
    ) -> Result<Self, ExecError> {
        let store = FileStore::with_fs(fs, state);
        let records = match store.load().map_err(|e| err("update state", e.0))? {
            None => BTreeMap::new(),
            Some(bytes) => {
                decode(&bytes).ok_or_else(|| ExecError::retry("update state is damaged"))?
            }
        };
        Ok(Self {
            store,
            artifacts,
            backend,
            host,
            records,
        })
    }

    /// The update of `component`, if any.
    pub fn record(&self, component: &str) -> Option<&Record> {
        self.records.get(component)
    }

    /// The artifact store.
    pub fn artifacts(&self) -> &ArtifactStore<F> {
        &self.artifacts
    }

    /// Saves the new phase of `component` (durably) before the caller acts on it.
    /// @relation(AGT-021, scope=function)
    fn set(
        &mut self,
        component: &str,
        artifact: Digest,
        phase: Phase,
        error: Option<String>,
    ) -> Result<(), ExecError> {
        self.records.insert(
            component.to_owned(),
            Record {
                artifact,
                phase,
                error,
            },
        );
        self.store
            .save(&encode(&self.records))
            .map_err(|e| err("saving update state", e.0))
    }

    /// Continues every update that a reboot or a power cut interrupted. Call once at start,
    /// before any [`install`](Self::install).
    ///
    /// # Errors
    ///
    /// When state cannot be saved or the bootloader cannot be read; nothing unsafe was done.
    /// @relation(AGT-022, scope=function)
    pub fn resume(&mut self) -> Result<Option<Progress>, ExecError> {
        let pending: Vec<(String, Record)> = self
            .records
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r.phase,
                    Phase::Activating | Phase::Testing | Phase::Rejected
                )
            })
            .map(|(c, r)| (c.clone(), r.clone()))
            .collect();
        let mut progress = None;
        for (component, record) in pending {
            if let Some(p) = self.after_boot(&component, &record)? {
                let rebooting = p == Progress::Rebooting;
                progress = Some(p);
                if rebooting {
                    break;
                }
            }
        }
        Ok(progress)
    }

    /// One interrupted update, after a (re)boot.
    /// @relation(AGT-022, scope=function)
    fn after_boot(
        &mut self,
        component: &str,
        record: &Record,
    ) -> Result<Option<Progress>, ExecError> {
        let artifact = record.artifact;
        let state = self
            .backend
            .boot_state()
            .map_err(|e| err("reading boot state", e))?;
        match (record.phase, state) {
            (_, BootState::FellBack) => {
                let reason = record.error.clone().unwrap_or_else(|| {
                    "the new slot did not boot; the bootloader fell back".into()
                });
                self.set(component, artifact, Phase::RolledBack, Some(reason))?;
                Ok(None)
            }
            (Phase::Activating, BootState::Idle) => self.arm_and_reboot(),
            (Phase::Activating, BootState::Pending) => {
                self.host.reboot();
                Ok(Some(Progress::Rebooting))
            }
            (Phase::Testing, BootState::Idle) => {
                // confirm() reached the bootloader, the saved phase did not.
                self.set(component, artifact, Phase::Confirmed, None)?;
                Ok(Some(Progress::Confirmed))
            }
            (Phase::Activating | Phase::Testing, BootState::Testing) => {
                self.set(component, artifact, Phase::Testing, None)?;
                match self.host.health_check() {
                    Ok(()) => {
                        self.backend
                            .confirm()
                            .map_err(|e| err("confirming the update", e))?;
                        self.set(component, artifact, Phase::Confirmed, None)?;
                        Ok(Some(Progress::Confirmed))
                    }
                    Err(reason) => {
                        let reason = format!("health check failed: {reason}");
                        self.set(component, artifact, Phase::Rejected, Some(reason))?;
                        self.reject_and_reboot()
                    }
                }
            }
            (Phase::Rejected, BootState::Testing | BootState::Pending) => self.reject_and_reboot(),
            (Phase::Rejected, BootState::Idle) => {
                // Only reachable if the bootloader cleared its state after falling back.
                let reason = record.error.clone();
                self.set(component, artifact, Phase::RolledBack, reason)?;
                Ok(None)
            }
            (phase, state) => Err(ExecError::retry(format!(
                "update of {component} is {phase} but the bootloader says {state:?}"
            ))),
        }
    }

    fn arm_and_reboot(&mut self) -> Result<Option<Progress>, ExecError> {
        self.backend
            .arm()
            .map_err(|e| err("arming the new slot", e))?;
        self.host.reboot();
        Ok(Some(Progress::Rebooting))
    }

    fn reject_and_reboot(&mut self) -> Result<Option<Progress>, ExecError> {
        self.backend
            .reject()
            .map_err(|e| err("rejecting the update", e))?;
        self.host.reboot();
        Ok(Some(Progress::Rebooting))
    }

    /// Installs `artifact` as `component`'s OS image and activates it. Idempotent: called again
    /// after a power cut or reboot, it continues where the update stands.
    ///
    /// # Errors
    ///
    /// When the artifact is missing or damaged (retry after fetching it again), when the
    /// install failed or the update was rolled back on this device (final, a permanent
    /// [`ExecError`]: the same artifact is not tried again), or when state cannot be saved.
    /// An install waiting for its activation gate is [`Progress::Waiting`], not an error.
    /// @relation(AGT-021, AGT-025, scope=function)
    pub fn install(
        &mut self,
        component: &str,
        artifact: &Digest,
        policy: &Policy,
    ) -> Result<Progress, ExecError> {
        if let Some(record) = self.records.get(component).cloned() {
            if record.artifact == *artifact {
                match record.phase {
                    Phase::Confirmed => return Ok(Progress::Confirmed),
                    Phase::Failed | Phase::RolledBack => {
                        return Err(ExecError::permanent(format!(
                            "{} {} on this device: {}",
                            hex(artifact),
                            record.phase,
                            record.error.as_deref().unwrap_or("no reason recorded")
                        )));
                    }
                    Phase::Installed => return self.activate(component, *artifact, policy),
                    Phase::Activating | Phase::Testing | Phase::Rejected => {
                        return match self.after_boot(component, &record)? {
                            Some(progress) => Ok(progress),
                            None => self.install(component, artifact, policy),
                        };
                    }
                    Phase::Installing => {}
                }
            } else if matches!(
                record.phase,
                Phase::Activating | Phase::Testing | Phase::Rejected
            ) {
                // Another update is between reboot and confirmation: finish it first.
                if let Some(Progress::Rebooting) = self.after_boot(component, &record)? {
                    return Ok(Progress::Rebooting);
                }
            }
        }
        // Check the bytes before announcing the install, so a missing artifact leaves no record.
        match self.artifacts.read_verified(artifact) {
            Ok(_) => {}
            Err(e @ (ArtifactError::Missing | ArtifactError::Corrupt)) => {
                return Err(err(&format!("artifact {}", hex(artifact)), e));
            }
            Err(e) => return Err(err("artifact store", e)),
        }
        self.set(component, *artifact, Phase::Installing, None)?;
        let path = self.artifacts.path(artifact);
        if let Err(reason) = self.backend.install(&path) {
            let reason = format!("install failed: {reason}");
            self.set(component, *artifact, Phase::Failed, Some(reason.clone()))?;
            return Err(ExecError::permanent(reason));
        }
        self.set(component, *artifact, Phase::Installed, None)?;
        self.activate(component, *artifact, policy)
    }

    /// Activation behind the gate (docs/24 §3.5): while it is closed the slot stays written but
    /// unarmed, so neither a power cut nor a reboot for another reason boots it.
    /// @relation(AGT-025, scope=function)
    fn activate(
        &mut self,
        component: &str,
        artifact: Digest,
        policy: &Policy,
    ) -> Result<Progress, ExecError> {
        if let Err(closed) = policy.check(&self.host) {
            return Ok(Progress::Waiting(closed));
        }
        self.set(component, artifact, Phase::Activating, None)?;
        self.arm_and_reboot()?;
        Ok(Progress::Rebooting)
    }
}
