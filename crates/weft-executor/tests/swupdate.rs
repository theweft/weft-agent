// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The `SWUpdate` backend through real processes: fake `swupdate`, `fw_printenv` and
//! `fw_setenv` executables on an environment file, and U-Boot's boot logic (boot counter,
//! `altbootcmd`, first boot of an armed slot) between the "reboots".
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use weft_executor::artifacts::{ArtifactStore, HostFs, parse_df};
use weft_executor::gates::{GateEnv, Policy};
use weft_executor::os_update::{BootState, Host, OsBackend, OsUpdater, Phase, Progress};
use weft_executor::swupdate::{BootEnv, Swupdate, SwupdateConfig, UBootEnv};
use weft_verifier::crypto::sha256;

/// Tests here write executables and then run them. Run in parallel, another test's fork can
/// inherit the still-open write handle, and executing the file fails with "text file busy"
/// (ETXTBSY). One test at a time avoids that.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Device {
    dir: PathBuf,
    stream: bool,
}

impl Device {
    fn new(name: &str) -> Device {
        let dir = std::env::temp_dir().join(format!("weft-swupdate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["bin", "artifacts", "run"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let env = dir.join("uboot.env");
        std::fs::write(&env, "weft_slot=a\nbootlimit=3\n").unwrap();
        let script = |name: &str, body: String| {
            let path = dir.join("bin").join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        script("fw_printenv", format!("cat '{}'\n", env.display()));
        script(
            "fw_setenv",
            format!(
                r#"set -e
[ "$1" = "-s" ] || exit 2
awk 'NR==FNR {{ i = index($0, "="); if (i == 0) next; n = substr($0, 1, i - 1); v = substr($0, i + 1); if (v == "") del[n] = 1; else set[n] = v; next }}
     {{ split($0, kv, "="); if ((kv[1] in set) || (kv[1] in del)) next; print }}
     END {{ for (n in set) print n "=" set[n] }}' "$2" '{env}' > '{env}.tmp'
mv '{env}.tmp' '{env}'
"#,
                env = env.display()
            ),
        );
        script(
            "swupdate",
            format!(
                r#"echo "$@" >> '{d}/swupdate.args'
if [ -e '{d}/swupdate.fail' ]; then echo "ERROR: hash mismatch in rootfs" >&2; exit 1; fi
if [ "$2" = /dev/stdin ]; then cat > '{d}/swupdate.stdin'; fi
"#,
                d = dir.display()
            ),
        );
        Device { dir, stream: false }
    }

    fn env_file(&self) -> PathBuf {
        self.dir.join("uboot.env")
    }

    fn env(&self) -> BTreeMap<String, String> {
        std::fs::read_to_string(self.env_file())
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    /// U-Boot at power-on: the boot counter while an upgrade is available, `altbootcmd` above
    /// the limit, and the boot script turning `ustate=1` into `ustate=2`.
    fn boot(&self) {
        let mut env = self.env();
        let num = |env: &BTreeMap<String, String>, k: &str| -> u32 {
            env.get(k).map_or(0, |v| v.parse().unwrap())
        };
        if env.get("upgrade_available").map(String::as_str) == Some("1") {
            let count = num(&env, "bootcount") + 1;
            env.insert("bootcount".into(), count.to_string());
            if count > num(&env, "bootlimit") {
                let back = if env["weft_slot"] == "a" { "b" } else { "a" };
                env.insert("weft_slot".into(), back.into());
                env.insert("ustate".into(), "3".into());
                env.insert("upgrade_available".into(), "0".into());
                env.insert("bootcount".into(), "0".into());
            }
        }
        if env.get("ustate").map(String::as_str) == Some("1") {
            env.insert("ustate".into(), "2".into());
        }
        let text = env.iter().fold(String::new(), |mut t, (k, v)| {
            let _ = writeln!(t, "{k}={v}");
            t
        });
        std::fs::write(self.env_file(), text).unwrap();
    }

    fn uboot(&self) -> UBootEnv {
        UBootEnv {
            printenv: self.dir.join("bin/fw_printenv"),
            setenv: self.dir.join("bin/fw_setenv"),
            scratch: self.dir.join("run"),
        }
    }

    fn backend(&self) -> Swupdate<UBootEnv> {
        Swupdate::new(
            SwupdateConfig {
                swupdate: self.dir.join("bin/swupdate"),
                public_key: Some(PathBuf::from("/etc/swupdate/public.pem")),
                selection: ["stable,copy1".into(), "stable,copy2".into()],
                default_bootlimit: 3,
                stream: self.stream,
            },
            self.uboot(),
        )
    }

    fn swupdate_calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("swupdate.args"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

struct TestHost {
    healthy: bool,
    rebooted: Rc<Cell<bool>>,
}

impl GateEnv for TestHost {
    fn utc_minute(&self) -> Option<u16> {
        None
    }
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

impl Host for TestHost {
    fn reboot(&mut self) {
        self.rebooted.set(true);
    }
    fn health_check(&mut self) -> Result<(), String> {
        if self.healthy {
            Ok(())
        } else {
            Err("pump.service is failed".into())
        }
    }
}

/// Boots the executor once: resume, then install `image`. Returns the progress and whether
/// it asked for a reboot.
fn executor_run(
    dev: &Device,
    image: &[u8],
    healthy: bool,
) -> (Result<Progress, String>, Option<Phase>, bool) {
    let rebooted = Rc::new(Cell::new(false));
    let artifacts = ArtifactStore::new(HostFs, dev.dir.join("artifacts"), 1 << 20);
    let digest = sha256(image);
    artifacts.put(image, &digest).unwrap();
    let host = TestHost {
        healthy,
        rebooted: rebooted.clone(),
    };
    let mut updater = OsUpdater::open(
        HostFs,
        dev.dir.join("os-update"),
        artifacts,
        dev.backend(),
        host,
    )
    .unwrap();
    let result = match updater.resume() {
        Ok(Some(Progress::Rebooting)) => Ok(Progress::Rebooting),
        Ok(_) => updater
            .install("os", &digest, &Policy::default())
            .map_err(|e| e.message),
        Err(e) => Err(e.message),
    };
    let phase = updater.record("os").map(|r| r.phase);
    (result, phase, rebooted.get())
}

/// @relation(AGT-023, scope=function)
#[test]
fn a_healthy_update_writes_the_other_slot_arms_it_and_is_confirmed() {
    let _serial = serial();
    let dev = Device::new("good");
    let (result, phase, rebooted) = executor_run(&dev, b"rootfs v2", true);
    assert_eq!(result, Ok(Progress::Rebooting));
    assert_eq!(phase, Some(Phase::Activating));
    assert!(rebooted);
    let calls = dev.swupdate_calls();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].ends_with("-m -e stable,copy2 -k /etc/swupdate/public.pem"),
        "{calls:?}"
    );
    assert!(calls[0].starts_with("-i "), "{calls:?}");
    let env = dev.env();
    assert_eq!(
        (
            env["weft_slot"].as_str(),
            env["ustate"].as_str(),
            env["upgrade_available"].as_str()
        ),
        ("b", "1", "1")
    );

    dev.boot();
    let (result, phase, rebooted) = executor_run(&dev, b"rootfs v2", true);
    assert_eq!(result, Ok(Progress::Confirmed));
    assert_eq!(phase, Some(Phase::Confirmed));
    assert!(!rebooted);
    let env = dev.env();
    assert_eq!(
        (
            env["weft_slot"].as_str(),
            env["ustate"].as_str(),
            env["upgrade_available"].as_str()
        ),
        ("b", "0", "0")
    );
    assert_eq!(dev.swupdate_calls().len(), 1, "not installed twice");
}

/// @relation(AGT-023, scope=function)
#[test]
fn an_unhealthy_update_is_rejected_and_u_boot_falls_back() {
    let _serial = serial();
    let dev = Device::new("bad");
    let (result, ..) = executor_run(&dev, b"rootfs v2 broken", false);
    assert_eq!(result, Ok(Progress::Rebooting));
    dev.boot();
    let (result, phase, rebooted) = executor_run(&dev, b"rootfs v2 broken", false);
    assert_eq!(result, Ok(Progress::Rebooting));
    assert_eq!(phase, Some(Phase::Rejected));
    assert!(rebooted);
    dev.boot(); // bootcount exceeds bootlimit: altbootcmd
    assert_eq!(dev.env()["weft_slot"], "a");
    let (result, phase, _) = executor_run(&dev, b"rootfs v2 broken", false);
    let message = result.unwrap_err();
    assert!(message.contains("rolled-back"), "{message}");
    assert!(message.contains("pump.service is failed"), "{message}");
    assert_eq!(phase, Some(Phase::RolledBack));

    // A newer image installs cleanly over the failed state, into slot b again.
    let (result, ..) = executor_run(&dev, b"rootfs v3", true);
    assert_eq!(result, Ok(Progress::Rebooting));
    assert!(
        dev.swupdate_calls()
            .last()
            .unwrap()
            .contains("stable,copy2")
    );
}

/// @relation(AGT-023, scope=function)
#[test]
fn a_failing_swupdate_fails_the_install_without_arming() {
    let _serial = serial();
    let dev = Device::new("fail");
    std::fs::write(dev.dir.join("swupdate.fail"), "").unwrap();
    let (result, phase, rebooted) = executor_run(&dev, b"rootfs v2", true);
    let message = result.unwrap_err();
    assert!(message.contains("hash mismatch in rootfs"), "{message}");
    assert_eq!(phase, Some(Phase::Failed));
    assert!(!rebooted);
    assert_eq!(dev.env()["weft_slot"], "a");
    assert!(!dev.env().contains_key("upgrade_available"));
}

/// @relation(AGT-023, scope=function)
#[test]
fn the_backend_refuses_to_overwrite_an_armed_slot_and_odd_variables() {
    let _serial = serial();
    let dev = Device::new("guards");
    let mut backend = dev.backend();
    backend.arm().unwrap();
    assert_eq!(backend.boot_state(), Ok(BootState::Pending));
    let error = backend.install(Path::new("/nonexistent")).unwrap_err();
    assert!(error.contains("Pending"), "{error}");
    assert_eq!(dev.swupdate_calls(), Vec::<String>::new());

    let mut env = dev.uboot();
    let error = env
        .set(&[("weft_slot", Some("a\nbootcmd reset"))])
        .unwrap_err();
    assert!(error.contains("refusing"), "{error}");
    assert_eq!(env.get("weft_slot"), Ok(Some("b".into())));
}

/// @relation(AGT-020, scope=function)
#[test]
fn free_space_comes_from_posix_df() {
    let _serial = serial();
    let gnu = "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
               /dev/mmcblk0p3     7172384   2133000   4672508      32% /var\n";
    assert_eq!(parse_df(gnu).unwrap(), 4_672_508 * 1024);
    let busybox = "Filesystem           1024-blocks    Used Available Capacity Mounted on\n\
                   /dev/root               253920    112204    128116  47% /\n";
    assert_eq!(parse_df(busybox).unwrap(), 128_116 * 1024);
    assert!(parse_df("garbage").is_err());
    // And the real thing, on this machine.
    let free = weft_executor::artifacts::FreeSpace::available(&HostFs, &std::env::temp_dir());
    assert!(free.unwrap() > 0);
}

/// libubootenv skips lines it cannot parse and still exits 0 (weft once wrote `name value`, which
/// U-Boot's own `fw_setenv` takes): a write that did not land must fail, not count as armed.
/// @relation(AGT-023, scope=function)
#[test]
fn an_ignored_environment_write_is_an_error() {
    let _serial = serial();
    let dev = Device::new("ignored");
    let bin = dev.dir.join("bin/fw_setenv");
    std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
    let mut backend = dev.backend();
    let error = backend.arm().unwrap_err();
    assert!(error.contains("reported success"), "{error}");
    assert!(error.contains("weft_slot"), "{error}");
}

/// Streaming: the artifact reaches `swupdate -i /dev/stdin` through a pipe, whole, and a
/// failing `swupdate` reports its own error even when it stops reading early.
/// @relation(AGT-023, scope=function)
#[test]
fn streaming_pipes_the_artifact_into_swupdate() {
    let _serial = serial();
    let mut dev = Device::new("stream");
    dev.stream = true;
    // Larger than a pipe buffer, so the copy really runs alongside the tool.
    let image: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let (result, phase, rebooted) = executor_run(&dev, &image, true);
    assert_eq!(result, Ok(Progress::Rebooting));
    assert_eq!(phase, Some(Phase::Activating));
    assert!(rebooted);
    let calls = dev.swupdate_calls();
    assert!(
        calls[0].starts_with("-i /dev/stdin -m -e stable,copy2"),
        "{calls:?}"
    );
    assert_eq!(
        std::fs::read(dev.dir.join("swupdate.stdin")).unwrap(),
        image
    );

    let mut dev = Device::new("stream-fail");
    dev.stream = true;
    std::fs::write(dev.dir.join("swupdate.fail"), "").unwrap();
    let (result, _, rebooted) = executor_run(&dev, &image, true);
    let error = result.unwrap_err();
    assert!(error.contains("hash mismatch in rootfs"), "{error}");
    assert!(!rebooted);
}
