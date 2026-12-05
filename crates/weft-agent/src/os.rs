// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! OS updates in the executor process (weft-design docs/24): one component (for example `os`)
//! is installed through `weft-executor`'s updater with the `SWUpdate` backend; every other
//! instruction goes to the L1 hooks.
//!
//! - **Artifacts** come from configured source directories (for example `<inbox>/artifacts` on
//!   a USB stick): a file named after the digest's hex, or any file whose SHA-256 matches. The
//!   digest is the trust, so the source needs none, and the executor parses nothing.
//! - **Resume** runs when the executor starts: after the reboot into a new slot it runs the
//!   health check and confirms or rejects (possibly rebooting again).
//! - **Health check:** the listed systemd units must become `active` and the optional command
//!   must succeed, within the timeout.
//! - **Activation** reboots with the configured command. The instruction then reports an error
//!   ("activating"), so it is not recorded as executed; after the reboot the same `Install`
//!   returns success once the update is confirmed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use weft_decider::{ExecError, Executor};
use weft_executor::artifacts::HostFs;
use weft_executor::os_update::{Host, OsUpdater, Progress};
use weft_executor::swupdate::{Swupdate, UBootEnv};
use weft_verifier::Instruction;
use weft_verifier::crypto::sha256;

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

impl OsComponent {
    /// Copies the artifact into the store from the first source that has it.
    /// @relation(AGT-024, scope=function)
    fn stage(&self, digest: &[u8; 32]) -> Result<(), ExecError> {
        let store = self.updater.artifacts();
        if store
            .contains(digest)
            .map_err(|e| ExecError(e.to_string()))?
        {
            return Ok(());
        }
        let name = hex(digest);
        for dir in &self.sources {
            let mut candidates = vec![dir.join(&name), dir.join(format!("{name}.swu"))];
            if let Ok(entries) = std::fs::read_dir(dir) {
                let mut rest: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                rest.sort();
                candidates.extend(rest);
            }
            for path in candidates {
                if let Some(bytes) = read_limited(&path, self.max_size)
                    && sha256(&bytes) == *digest
                {
                    return store
                        .put(&bytes, digest)
                        .map_err(|e| ExecError(format!("staging {name}: {e}")));
                }
            }
        }
        Err(ExecError(format!(
            "artifact {name} not found in {:?}",
            self.sources
        )))
    }
}

/// A regular file's contents if it is at most `max` bytes.
fn read_limited(path: &Path, max: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    std::fs::read(path).ok()
}

/// The executor: OS updates for one component, hooks for everything else.
pub struct AgentExecutor {
    /// L1 hooks and config files.
    pub hooks: HookExecutor,
    /// OS updates, when configured.
    pub os: Option<OsComponent>,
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
    /// @relation(AGT-024, scope=function)
    fn execute(&mut self, instruction: &Instruction) -> Result<(), ExecError> {
        match (instruction, &mut self.os) {
            (
                Instruction::Install {
                    component,
                    artifact,
                },
                Some(os),
            ) if *component == os.name => {
                os.stage(artifact)?;
                match os.updater.install(component, artifact)? {
                    Progress::Confirmed => Ok(()),
                    Progress::Rebooting => Err(ExecError(format!(
                        "activating {}: rebooting into the new slot",
                        hex(artifact)
                    ))),
                }
            }
            _ => self.hooks.execute(instruction),
        }
    }
}
