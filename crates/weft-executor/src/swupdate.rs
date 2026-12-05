// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `SWUpdate` backend for A/B devices with U-Boot (weft-design docs/24 §3.4, §3.6).
//!
//! `SWUpdate` runs as a one-shot process that only writes the inactive slot:
//! `swupdate -i <artifact> -m -e <selection> [-k <key>]`. `-m` keeps it from setting the update
//! state; weft sets the bootloader variables itself when it arms the slot, so writing and arming
//! stay separate (a power cut before activation cannot boot the new image). The image's
//! `sw-description` must therefore not switch slots (no `bootenv` for the slot variable).
//!
//! # Bootloader contract (U-Boot environment)
//!
//! | Variable | Meaning |
//! |---|---|
//! | `weft_slot` | `a` or `b`: the slot U-Boot boots |
//! | `ustate` | `SWUpdate`'s update state: `0` ok, `1` installed (armed), `2` testing, `3` failed |
//! | `upgrade_available`, `bootcount`, `bootlimit` | U-Boot's boot counter: while `upgrade_available=1` every boot counts, and above `bootlimit` U-Boot runs `altbootcmd` |
//!
//! The board's boot script must, at every boot: turn `ustate=1` into `ustate=2` (first boot of
//! the new slot), and in `altbootcmd` switch `weft_slot` back, set `ustate=3`,
//! `upgrade_available=0`, `bootcount=0` and save. The executor:
//!
//! - **arm:** `weft_slot=<other>`, `ustate=1`, `upgrade_available=1`, `bootcount=0`, in one
//!   `fw_setenv -s` script (one atomic environment write; libubootenv's `name=value` format), read
//!   back with `fw_printenv`, because libubootenv skips malformed lines and still succeeds;
//! - **confirm:** `ustate=0`, `upgrade_available=0`, `bootcount=0`;
//! - **reject:** `bootcount=<bootlimit>`, so the next boot exceeds the limit and falls back.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::os_update::{BootState, OsBackend};

/// Reads and writes bootloader variables.
pub trait BootEnv {
    /// The value of `name`, `None` when it is not set.
    ///
    /// # Errors
    ///
    /// When the environment cannot be read.
    fn get(&self, name: &str) -> Result<Option<String>, String>;

    /// Sets (`Some`) or deletes (`None`) several variables in one write of the environment.
    ///
    /// # Errors
    ///
    /// When the environment cannot be written; then none of the changes may have happened.
    fn set(&mut self, vars: &[(&str, Option<&str>)]) -> Result<(), String>;
}

/// Runs `command` and returns its standard output, or the error with its standard error.
fn run(command: &mut Command) -> Result<Vec<u8>, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command.output().map_err(|e| format!("{program}: {e}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "{program} failed ({}): {}",
            output.status,
            stderr.trim()
        ))
    }
}

/// The U-Boot environment through libubootenv's `fw_printenv` and `fw_setenv`.
#[derive(Clone, Debug)]
pub struct UBootEnv {
    /// `fw_printenv`.
    pub printenv: PathBuf,
    /// `fw_setenv`.
    pub setenv: PathBuf,
    /// A directory only the executor writes, for the `fw_setenv -s` script.
    pub scratch: PathBuf,
}

impl BootEnv for UBootEnv {
    /// @relation(AGT-023, scope=function)
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        // All variables, one `name=value` per line: avoids telling "not set" from a failure.
        let out = run(&mut Command::new(&self.printenv))?;
        let text = String::from_utf8_lossy(&out);
        Ok(text.lines().find_map(|line| {
            let (n, v) = line.split_once('=')?;
            (n == name).then(|| v.to_owned())
        }))
    }

    /// @relation(AGT-023, scope=function)
    fn set(&mut self, vars: &[(&str, Option<&str>)]) -> Result<(), String> {
        let mut script = String::new();
        for (name, value) in vars {
            let safe = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.,".contains(&b))
            };
            if !safe(name) || value.is_some_and(|v| !safe(v)) {
                return Err(format!("refusing bootloader variable {name}={value:?}"));
            }
            // libubootenv's script format: `name=value`, `name=` deletes. It skips lines
            // without `=` silently and still exits 0 (U-Boot's own fw_setenv uses
            // `name value`), hence the read-back below.
            let _ = writeln!(script, "{name}={}", value.unwrap_or(""));
        }
        let path = self.scratch.join("fw_setenv.script");
        std::fs::write(&path, script).map_err(|e| format!("{}: {e}", path.display()))?;
        let result = run(Command::new(&self.setenv).arg("-s").arg(&path));
        let _ = std::fs::remove_file(&path);
        result?;
        // A write the tool ignored must not count as done.
        for (name, value) in vars {
            let now = self.get(name)?;
            if now.as_deref() != *value {
                return Err(format!(
                    "{} reported success, but {name} is {now:?}, not {value:?}",
                    self.setenv.display()
                ));
            }
        }
        Ok(())
    }
}

/// How the executor calls `SWUpdate`.
#[derive(Clone, Debug)]
pub struct SwupdateConfig {
    /// The `swupdate` binary.
    pub swupdate: PathBuf,
    /// Public key for `SWUpdate`'s own signature check (`-k`); `None` only on development
    /// images built without `CONFIG_SIGNED_IMAGES`.
    pub public_key: Option<PathBuf>,
    /// `-e` selection that writes slot a, and the one that writes slot b
    /// (for example `stable,copy1` and `stable,copy2`).
    pub selection: [String; 2],
    /// `bootlimit` when the environment does not set it.
    pub default_bootlimit: u32,
}

/// [`OsBackend`] through `SWUpdate` and a [`BootEnv`].
#[derive(Clone, Debug)]
pub struct Swupdate<E> {
    config: SwupdateConfig,
    env: E,
}

impl<E: BootEnv> Swupdate<E> {
    /// A backend with `config` on the bootloader environment `env`.
    pub fn new(config: SwupdateConfig, env: E) -> Self {
        Self { config, env }
    }

    /// The bootloader environment.
    pub fn env(&self) -> &E {
        &self.env
    }

    fn slot(&self) -> Result<char, String> {
        match self.env.get("weft_slot")?.as_deref() {
            Some("a") | None => Ok('a'),
            Some("b") => Ok('b'),
            Some(other) => Err(format!("weft_slot is {other:?}, not a or b")),
        }
    }

    fn other(slot: char) -> char {
        if slot == 'a' { 'b' } else { 'a' }
    }
}

impl<E: BootEnv> OsBackend for Swupdate<E> {
    /// @relation(AGT-023, scope=function)
    fn install(&mut self, artifact: &Path) -> Result<(), String> {
        let state = self.boot_state()?;
        if matches!(state, BootState::Pending | BootState::Testing) {
            return Err(format!(
                "an update is {state:?}; writing the other slot now could overwrite it"
            ));
        }
        let target = Self::other(self.slot()?);
        let [a, b] = &self.config.selection;
        let selection = if target == 'a' { a } else { b };
        let mut command = Command::new(&self.config.swupdate);
        command
            .arg("-i")
            .arg(artifact)
            .arg("-m")
            .arg("-e")
            .arg(selection);
        if let Some(key) = &self.config.public_key {
            command.arg("-k").arg(key);
        }
        run(&mut command)?;
        self.env.set(&[
            ("ustate", Some("0")),
            ("upgrade_available", Some("0")),
            ("bootcount", Some("0")),
        ])
    }

    /// @relation(AGT-023, scope=function)
    fn arm(&mut self) -> Result<(), String> {
        let target = Self::other(self.slot()?).to_string();
        self.env.set(&[
            ("weft_slot", Some(&target)),
            ("ustate", Some("1")),
            ("upgrade_available", Some("1")),
            ("bootcount", Some("0")),
        ])
    }

    fn boot_state(&self) -> Result<BootState, String> {
        match self.env.get("ustate")?.as_deref() {
            None | Some("0") => Ok(BootState::Idle),
            Some("1") => Ok(BootState::Pending),
            Some("2") => Ok(BootState::Testing),
            Some("3") => Ok(BootState::FellBack),
            Some(other) => Err(format!("unexpected ustate {other:?}")),
        }
    }

    fn confirm(&mut self) -> Result<(), String> {
        self.env.set(&[
            ("ustate", Some("0")),
            ("upgrade_available", Some("0")),
            ("bootcount", Some("0")),
        ])
    }

    fn reject(&mut self) -> Result<(), String> {
        let limit = match self.env.get("bootlimit")? {
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| format!("bootlimit is {v:?}"))?,
            None => self.config.default_bootlimit,
        };
        self.env.set(&[("bootcount", Some(&limit.to_string()))])
    }
}
