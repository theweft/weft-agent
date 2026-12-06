// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The executor with OS updates configured: artifacts staged from a source directory, the
//! `SWUpdate` backend through fake `swupdate`/`fw_printenv`/`fw_setenv`, activation by the reboot
//! command, and the health check at the next start.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use weft_agent::executor::HookExecutor;
use weft_agent::os::{AgentExecutor, OsComponent, SystemdHost};
use weft_decider::Executor;
use weft_executor::artifacts::{ArtifactStore, HostFs};
use weft_executor::os_update::{OsUpdater, Phase};
use weft_executor::swupdate::{Swupdate, SwupdateConfig, UBootEnv};
use weft_verifier::Instruction;
use weft_verifier::crypto::sha256;

/// Executables written here and run right away: parallel forks could make them "text file
/// busy" (ETXTBSY), so one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn device(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("weft-os-exec-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bin", "state/artifacts", "usb/artifacts", "config"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let env = dir.join("uboot.env");
    std::fs::write(&env, "weft_slot=a\nbootlimit=3\n").unwrap();
    let bin = dir.join("bin");
    script(&bin, "fw_printenv", &format!("cat '{}'\n", env.display()));
    script(
        &bin,
        "fw_setenv",
        &format!(
            r#"awk 'NR==FNR {{ i = index($0, "="); if (i == 0) next; n = substr($0, 1, i - 1); v = substr($0, i + 1); if (v == "") del[n] = 1; else set[n] = v; next }}
     {{ split($0, kv, "="); if ((kv[1] in set) || (kv[1] in del)) next; print }}
     END {{ for (n in set) print n "=" set[n] }}' "$2" '{e}' > '{e}.tmp' && mv '{e}.tmp' '{e}'
"#,
            e = env.display()
        ),
    );
    script(
        &bin,
        "swupdate",
        &format!("echo \"$@\" >> '{}/swupdate.args'\n", dir.display()),
    );
    dir
}

fn executor(dir: &Path) -> AgentExecutor {
    let backend = Swupdate::new(
        SwupdateConfig {
            swupdate: dir.join("bin/swupdate"),
            public_key: None,
            selection: ["stable,copy1".into(), "stable,copy2".into()],
            default_bootlimit: 3,
            stream: false,
        },
        UBootEnv {
            printenv: dir.join("bin/fw_printenv"),
            setenv: dir.join("bin/fw_setenv"),
            scratch: dir.join("state"),
        },
    );
    let host = SystemdHost {
        reboot_command: format!("touch '{}/rebooted'", dir.display()),
        units: Vec::new(),
        command: Some(format!("test -e '{}/healthy'", dir.display())),
        timeout: Duration::from_secs(5),
    };
    let updater = OsUpdater::open(
        HostFs,
        dir.join("state/os-update"),
        ArtifactStore::new(HostFs, dir.join("state/artifacts"), 1 << 20),
        backend,
        host,
    )
    .unwrap();
    let mut executor = AgentExecutor {
        hooks: HookExecutor {
            config_dir: dir.join("config"),
            on_config: None,
            on_install: Some(format!(
                "echo \"$WEFT_COMPONENT\" >> '{}/hook.log'",
                dir.display()
            )),
            on_remove: None,
        },
        os: Some(OsComponent {
            name: "os".into(),
            updater,
            sources: vec![dir.join("usb/artifacts")],
            max_size: 1 << 20,
        }),
        apps: None,
    };
    executor.resume().unwrap();
    executor
}

fn env_var(dir: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(dir.join("uboot.env"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")).map(str::to_owned))
}

/// U-Boot's first boot of the armed slot.
fn boot(dir: &Path) {
    let text = std::fs::read_to_string(dir.join("uboot.env"))
        .unwrap()
        .replace("ustate=1", "ustate=2");
    std::fs::write(dir.join("uboot.env"), text).unwrap();
    let _ = std::fs::remove_file(dir.join("rebooted"));
}

fn install(component: &str, image: &[u8]) -> Instruction {
    Instruction::Install {
        component: component.into(),
        artifact: sha256(image),
        deployments: vec![[7; 32]],
        activation: None,
        grants: Vec::new(),
    }
}

/// @relation(AGT-024, scope=function)
#[test]
fn an_os_install_is_staged_activated_and_confirmed_after_the_reboot() {
    let _serial = serial();
    let dir = device("good");
    let image = b"rootfs v2";
    // On the stick under any name: the digest finds it.
    std::fs::write(dir.join("usb/artifacts/update.swu"), image).unwrap();

    let mut exec = executor(&dir);
    let error = exec.execute(&install("os", image)).unwrap_err();
    assert!(error.message.contains("activating"), "{error:?}");
    assert!(dir.join("rebooted").exists());
    assert_eq!(env_var(&dir, "weft_slot").as_deref(), Some("b"));
    assert!(
        std::fs::read_to_string(dir.join("swupdate.args"))
            .unwrap()
            .contains("-m -e stable,copy2")
    );

    // After the reboot: the executor starts, resumes, checks health and confirms.
    boot(&dir);
    std::fs::write(dir.join("healthy"), "").unwrap();
    let mut exec = executor(&dir);
    assert_eq!(
        exec.os
            .as_ref()
            .unwrap()
            .updater
            .record("os")
            .unwrap()
            .phase,
        Phase::Confirmed
    );
    assert_eq!(env_var(&dir, "ustate").as_deref(), Some("0"));
    // The decider's retry of the same instruction now succeeds without reinstalling.
    exec.execute(&install("os", image)).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("swupdate.args"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    assert!(!dir.join("rebooted").exists());
}

/// @relation(AGT-024, scope=function)
#[test]
fn a_failed_health_check_at_start_rejects_and_reboots() {
    let _serial = serial();
    let dir = device("unhealthy");
    let image = b"rootfs v2 broken";
    std::fs::write(dir.join("usb/artifacts/x"), image).unwrap();
    let mut exec = executor(&dir);
    assert!(exec.execute(&install("os", image)).is_err());
    boot(&dir);
    let exec = executor(&dir); // no "healthy" marker
    let record = exec
        .os
        .as_ref()
        .unwrap()
        .updater
        .record("os")
        .unwrap()
        .clone();
    assert_eq!(record.phase, Phase::Rejected);
    assert!(record.error.unwrap().contains("health check failed"));
    assert!(dir.join("rebooted").exists());
    assert_eq!(env_var(&dir, "bootcount").as_deref(), Some("3"));
}

/// @relation(AGT-024, scope=function)
#[test]
fn other_components_use_the_hooks_and_missing_artifacts_are_reported() {
    let _serial = serial();
    let dir = device("other");
    let mut exec = executor(&dir);
    exec.execute(&install("app/pump", b"container")).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("hook.log")).unwrap(),
        "app/pump\n"
    );
    let error = exec
        .execute(&install("os", b"not on the stick"))
        .unwrap_err();
    assert!(error.message.contains("not found"), "{error:?}");
    assert!(exec.os.as_ref().unwrap().updater.record("os").is_none());
}

/// The health command runs without a `timeout` binary and is stopped at the deadline.
/// @relation(AGT-024, scope=function)
#[test]
fn the_health_command_is_bounded_without_a_timeout_binary() {
    let mut host = SystemdHost {
        reboot_command: "true".into(),
        units: Vec::new(),
        command: Some("sleep 30".into()),
        timeout: Duration::from_millis(300),
    };
    let started = std::time::Instant::now();
    let error = weft_executor::os_update::Host::health_check(&mut host).unwrap_err();
    assert!(error.contains("did not finish in time"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5));
    host.command = Some("exit 3".into());
    host.timeout = Duration::from_secs(5);
    let error = weft_executor::os_update::Host::health_check(&mut host).unwrap_err();
    assert!(error.contains("failed"), "{error}");
}

/// A UTC window that does not contain the current minute (it starts in 10 minutes).
fn window_later() -> Vec<u8> {
    let minute = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        % 86_400
        / 60;
    let from = i64::try_from((minute + 10) % 1440).unwrap();
    let to = i64::try_from((minute + 20) % 1440).unwrap();
    weft_verifier::cbor::encode(&weft_verifier::cbor::Value::Array(vec![
        weft_verifier::cbor::Value::map([
            ("gate", weft_verifier::cbor::Value::text("window")),
            ("from", weft_verifier::cbor::Value::Int(from)),
            ("to", weft_verifier::cbor::Value::Int(to)),
        ]),
    ]))
    .unwrap()
}

/// Behind a closed gate the image is written but the slot is not armed and nothing reboots; the
/// error says why and is worth retrying. Once the gate opens, the same install activates.
/// @relation(AGT-025, scope=function)
#[test]
fn a_closed_activation_gate_leaves_the_written_slot_unarmed() {
    let _serial = serial();
    let dir = device("gated");
    let image = b"rootfs v2 gated";
    std::fs::write(dir.join("usb/artifacts/update.swu"), image).unwrap();
    let mut exec = executor(&dir);
    let mut gated = install("os", image);
    if let Instruction::Install { activation, .. } = &mut gated {
        *activation = Some(window_later());
    }
    let error = exec.execute(&gated).unwrap_err();
    assert!(
        error.message.contains("waiting for activation"),
        "{error:?}"
    );
    assert!(error.message.contains("outside the window"), "{error:?}");
    assert!(!error.permanent);
    assert!(dir.join("swupdate.args").exists(), "the image is written");
    assert!(!dir.join("rebooted").exists());
    assert_ne!(env_var(&dir, "ustate").as_deref(), Some("1"), "not armed");
    // Still closed on the next round, then open (a policy without gates).
    assert!(exec.execute(&gated).is_err());
    assert!(!dir.join("rebooted").exists());
    let error = exec.execute(&install("os", image)).unwrap_err();
    assert!(error.message.contains("activating"), "{error:?}");
    assert!(dir.join("rebooted").exists());
}

/// An install `SWUpdate` refuses has failed for good: the decider will not try it again.
/// @relation(AGT-026, scope=function)
#[test]
fn a_failed_os_install_is_permanent() {
    let _serial = serial();
    let dir = device("refused");
    script(&dir.join("bin"), "swupdate", "exit 1\n");
    let image = b"rootfs v2 refused";
    std::fs::write(dir.join("usb/artifacts/update.swu"), image).unwrap();
    let mut exec = executor(&dir);
    let error = exec.execute(&install("os", image)).unwrap_err();
    assert!(error.permanent, "{error:?}");
    let again = exec.execute(&install("os", image)).unwrap_err();
    assert!(again.permanent, "{again:?}");
}

/// logind's `ListInhibitors` reply as `busctl --json=short` prints it: only block-mode locks on
/// shutdown count.
/// @relation(AGT-025, scope=function)
#[test]
fn shutdown_blockers_are_read_from_logind() {
    let reply = br#"{"type":"a(ssssuu)","data":[[["shutdown:sleep","pump","batch run 17","block",0,812],["sleep","NetworkManager","suspend","delay",0,600],["shutdown","logger","flush","delay",0,700],["idle","gdm","session","block",0,900]]]}"#;
    assert_eq!(
        weft_agent::os::blocking_shutdown(reply).unwrap(),
        vec!["pump (batch run 17)".to_owned()]
    );
    assert_eq!(
        weft_agent::os::blocking_shutdown(br#"{"type":"a(ssssuu)","data":[[]]}"#).unwrap(),
        Vec::<String>::new()
    );
    assert!(weft_agent::os::blocking_shutdown(b"nonsense").is_err());
}

/// The operating system cannot be removed: an absent deployment of it fails for good.
/// @relation(AGT-028, scope=function)
#[test]
fn the_os_component_cannot_be_removed() {
    let _serial = serial();
    let dir = device("remove-os");
    let mut exec = executor(&dir);
    let error = exec
        .execute(&Instruction::Remove {
            component: "os".into(),
            deployments: vec![[7; 32]],
            activation: None,
        })
        .unwrap_err();
    assert!(error.permanent, "{error:?}");
    assert!(error.message.contains("cannot be removed"), "{error:?}");
}
