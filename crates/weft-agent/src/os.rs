// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! OS updates and apps in the executor process (weft-design docs/24, docs/08): one component
//! (for example `os`) is installed through `weft-executor`'s updater with the `SWUpdate`
//! backend, components below the app prefix (for example `app/pump`) run as Podman containers
//! (`weft_executor::podman`), and every other instruction goes to the L1 hooks.
//!
//! - **Artifacts** come from configured source directories (for example `<inbox>/artifacts` on
//!   a USB stick): a file named after the digest's hex, or any file whose SHA-256 matches. The
//!   digest is the trust, so the source needs none, and the executor parses nothing. Files are
//!   read in pieces: an image never has to fit in memory.
//! - **Resume** runs when the executor starts: after the reboot into a new slot it runs the
//!   health check and confirms or rejects (possibly rebooting again).
//! - **Health check:** the listed systemd units must become `active` and the optional command
//!   must succeed, within the timeout.
//! - **Activation** waits for the deployment's signed activation gate (`weft_executor::gates`):
//!   the UTC time from the system clock, inhibitor locks from logind. While it is closed the
//!   instruction reports "waiting for activation" (try again next round); once it opens the
//!   executor reboots with the configured command and reports "activating". Either way it is not
//!   recorded as executed; after the reboot the same `Install` returns success once the update
//!   is confirmed. An install that failed or was rolled back is reported as failed for good.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use weft_decider::{ExecError, Executor};
use weft_executor::artifacts::{ArtifactError, ArtifactStore, HostFs, sha256_stream};
use weft_executor::gates::{GateEnv, Policy};
use weft_executor::os_update::{Host, OsUpdater, Progress};
use weft_executor::podman::Podman;
use weft_executor::swupdate::{Swupdate, UBootEnv};
use weft_verifier::Instruction;

use crate::executor::HookExecutor;
use crate::hex;

/// Default for the health check timeout: weft-design facts `agent.health_check_timeout`.
pub const DEFAULT_HEALTH_TIMEOUT: Duration = Duration::from_secs(300);

/// Reboot and health check through systemd.
#[derive(Clone, Debug)]
pub struct SystemdHost {
    /// Run with `/bin/sh -c` to reboot (trusted local configuration), e.g. `systemctl reboot`.
    pub reboot_command: String,
    /// Units that must be `active`.
    pub units: Vec<String>,
    /// Run with `/bin/sh -c`; must exit 0.
    pub command: Option<String>,
    /// How long the units may take to become active, and the command to finish.
    pub timeout: Duration,
}

fn sh(command: &str) -> Result<(), String> {
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .status()
        .map_err(|e| format!("`{command}`: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`{command}` failed: {status}"))
    }
}

/// Runs `command` with `/bin/sh -c` and kills it at `deadline`. No `timeout` binary: small
/// images (`BusyBox` without the applet) do not have one.
fn sh_until(command: &str, deadline: Instant) -> Result<(), String> {
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .spawn()
        .map_err(|e| format!("`{command}`: {e}"))?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("`{command}` failed: {status}")),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("`{command}` did not finish in time"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("`{command}`: {e}")),
        }
    }
}

/// Before this (2026-01-01 UTC) the system clock is taken as unset: time windows stay closed.
const CLOCK_FLOOR: u64 = 1_767_225_600;

/// The gates' view of this system: the clock and logind.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemGates;

impl GateEnv for SystemdHost {
    fn utc_minute(&self) -> Option<u16> {
        SystemGates.utc_minute()
    }

    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        SystemGates.shutdown_inhibitors()
    }
}

impl GateEnv for SystemGates {
    /// @relation(AGT-025, scope=function)
    fn utc_minute(&self) -> Option<u16> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        (now >= CLOCK_FLOOR).then(|| u16::try_from(now % 86_400 / 60).unwrap_or(0))
    }

    /// Asks logind (`ListInhibitors` through `busctl`) for locks in block mode on shutdown.
    /// @relation(AGT-025, scope=function)
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        let out = Command::new("busctl")
            .args([
                "--json=short",
                "call",
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "ListInhibitors",
            ])
            .output()
            .map_err(|e| format!("busctl: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "busctl: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        blocking_shutdown(&out.stdout)
    }
}

/// The shutdown blockers in `busctl --json=short` output of `ListInhibitors`
/// (`a(ssssuu)`: what, who, why, mode, uid, pid).
///
/// # Errors
///
/// When the output is not what logind returns.
pub fn blocking_shutdown(json: &[u8]) -> Result<Vec<String>, String> {
    let reply: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("logind reply: {e}"))?;
    let locks = reply
        .get("data")
        .and_then(|d| d.get(0))
        .and_then(serde_json::Value::as_array)
        .ok_or("logind reply without inhibitor list")?;
    Ok(locks
        .iter()
        .filter_map(|lock| {
            let field = |i: usize| lock.get(i).and_then(serde_json::Value::as_str);
            let blocks = field(0)?.split(':').any(|w| w == "shutdown") && field(3)? == "block";
            blocks.then(|| format!("{} ({})", field(1).unwrap_or("?"), field(2).unwrap_or("")))
        })
        .collect())
}

impl Host for SystemdHost {
    fn reboot(&mut self) {
        if let Err(e) = sh(&self.reboot_command) {
            // The update stays in its saved phase and continues at the next start.
            eprintln!("weft-agent: reboot: {e}");
        }
    }

    /// @relation(AGT-024, scope=function)
    fn health_check(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + self.timeout;
        for unit in &self.units {
            loop {
                let out = Command::new("systemctl")
                    .args(["is-active", unit])
                    .output()
                    .map_err(|e| format!("systemctl: {e}"))?;
                let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                match state.as_str() {
                    "active" => break,
                    "activating" | "reloading" if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    _ if Instant::now() >= deadline => {
                        return Err(format!("{unit} is {state} after {:?}", self.timeout));
                    }
                    "failed" | "inactive" => return Err(format!("{unit} is {state}")),
                    _ => std::thread::sleep(Duration::from_secs(1)),
                }
            }
        }
        if let Some(command) = &self.command {
            sh_until(command, deadline)?;
        }
        Ok(())
    }
}

/// The OS updater as the executor uses it.
pub type Updater = OsUpdater<HostFs, Swupdate<UBootEnv>, SystemdHost>;

/// OS updates for one component.
pub struct OsComponent {
    /// The component name in deployment documents.
    pub name: String,
    /// The updater.
    pub updater: Updater,
    /// Directories to take artifacts from.
    pub sources: Vec<PathBuf>,
    /// Largest artifact read from a source.
    pub max_size: u64,
}

/// Copies `digest` into `store` from the first source directory that has it, in pieces: a file
/// named after the digest (optionally with `extension`) is streamed in and checked on the way;
/// any other file is hashed first, so only the matching one is copied.
/// @relation(AGT-020, AGT-024, scope=function)
fn stage(
    store: &ArtifactStore<HostFs>,
    sources: &[PathBuf],
    max_size: u64,
    digest: &[u8; 32],
    extension: &str,
) -> Result<(), ExecError> {
    if store
        .contains(digest)
        .map_err(|e| ExecError::retry(e.to_string()))?
    {
        return Ok(());
    }
    let name = hex(digest);
    for dir in sources {
        let named = [dir.join(&name), dir.join(format!("{name}{extension}"))];
        let mut rest: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|entries| entries.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        rest.sort();
        for path in named.iter().chain(rest.iter()) {
            let Some(size) = regular_size(path, max_size) else {
                continue;
            };
            if !named.contains(path) && hash_file(path).as_ref() != Some(digest) {
                continue;
            }
            let Ok(mut file) = std::fs::File::open(path) else {
                continue;
            };
            match store.put_from(&mut file, size, digest) {
                Ok(()) => return Ok(()),
                Err(ArtifactError::Mismatch) => {}
                Err(e) => return Err(ExecError::retry(format!("staging {name}: {e}"))),
            }
        }
    }
    Err(ExecError::retry(format!(
        "artifact {name} not found in {sources:?}"
    )))
}

/// Apps (components below the prefix) as Podman containers.
pub struct Apps {
    /// The backend, with its own artifact store.
    pub podman: Podman,
    /// Directories to take image archives from.
    pub sources: Vec<PathBuf>,
    /// Largest archive read from a source.
    pub max_size: u64,
}

/// A regular file's size if it is at most `max` bytes.
fn regular_size(path: &Path, max: u64) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    (meta.is_file() && meta.len() <= max).then_some(meta.len())
}

/// A file's SHA-256, read in pieces.
fn hash_file(path: &Path) -> Option<[u8; 32]> {
    let mut file = std::io::BufReader::with_capacity(1 << 16, std::fs::File::open(path).ok()?);
    sha256_stream(&mut file).ok()
}

/// The executor: OS updates for one component, apps through Podman, hooks for everything else.
pub struct AgentExecutor {
    /// L1 hooks and config files.
    pub hooks: HookExecutor,
    /// OS updates, when configured.
    pub os: Option<OsComponent>,
    /// Apps, when configured.
    pub apps: Option<Apps>,
}

impl AgentExecutor {
    /// Continues an update a reboot interrupted (health check, confirm or reject). Call once
    /// when the executor starts.
    ///
    /// # Errors
    ///
    /// When the update state cannot be read or saved.
    /// @relation(AGT-024, scope=function)
    pub fn resume(&mut self) -> Result<(), ExecError> {
        if let Some(os) = &mut self.os {
            os.updater.resume()?;
        }
        Ok(())
    }
}

impl Executor for AgentExecutor {
    /// @relation(AGT-024, AGT-029, scope=function)
    fn execute(&mut self, instruction: &Instruction) -> Result<(), ExecError> {
        if let Some(apps) = &mut self.apps {
            match instruction {
                Instruction::Install {
                    component,
                    artifact,
                    activation,
                    grants,
                    ..
                } if apps.podman.app(component).is_some() => {
                    stage(
                        apps.podman.store(),
                        &apps.sources,
                        apps.max_size,
                        artifact,
                        ".tar",
                    )?;
                    let policy = Policy::parse(activation.as_deref());
                    return apps
                        .podman
                        .install(component, artifact, grants, &policy, &SystemGates);
                }
                Instruction::Remove {
                    component,
                    activation,
                    ..
                } if apps.podman.app(component).is_some() => {
                    let policy = Policy::parse(activation.as_deref());
                    return apps.podman.remove(component, &policy, &SystemGates);
                }
                Instruction::ApplyConfig { component, .. }
                    if apps.podman.app(component).is_some() =>
                {
                    // The hooks write <config-dir>/<component>.json; the app gets a copy.
                    self.hooks.execute(instruction)?;
                    return apps.podman.config_changed(component);
                }
                _ => {}
            }
        }
        match (instruction, &mut self.os) {
            (
                Instruction::Install {
                    component,
                    artifact,
                    activation,
                    ..
                },
                Some(os),
            ) if *component == os.name => {
                stage(
                    os.updater.artifacts(),
                    &os.sources,
                    os.max_size,
                    artifact,
                    ".swu",
                )?;
                let policy = Policy::parse(activation.as_deref());
                match os.updater.install(component, artifact, &policy)? {
                    Progress::Confirmed => Ok(()),
                    Progress::Rebooting => Err(ExecError::retry(format!(
                        "activating {}: rebooting into the new slot",
                        hex(artifact)
                    ))),
                    Progress::Waiting(closed) => Err(ExecError::retry(format!(
                        "waiting for activation of {}: {closed}",
                        hex(artifact)
                    ))),
                }
            }
            (Instruction::Remove { component, .. }, Some(os)) if *component == os.name => {
                Err(ExecError::permanent(format!(
                    "{component} is the operating system: it cannot be removed"
                )))
            }
            _ => self.hooks.execute(instruction),
        }
    }
}
