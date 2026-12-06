// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The Podman app backend: the unit it writes for each set of grants, and the install, gate,
//! health check, rollback and remove flows against fake `podman` and `systemctl` executables.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use weft_executor::artifacts::{ArtifactStore, HostFs};
use weft_executor::gates::{GateEnv, Policy};
use weft_executor::podman::{Podman, PodmanConfig, loaded_image, unit_file, unit_path};
use weft_verifier::cbor::{self, Value};
use weft_verifier::crypto::sha256;

const CONFIG_DIR: &str = "/var/lib/weft/apps/config/pump";

fn grants(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// @relation(AGT-029, scope=function)
#[test]
fn without_grants_the_app_is_sandboxed() {
    let unit = unit_file(
        "pump",
        "localhost/weft/pump:abc",
        &[],
        std::path::Path::new(CONFIG_DIR),
    )
    .unwrap();
    for line in [
        "Image=localhost/weft/pump:abc",
        "ContainerName=weft-pump",
        "Pull=never",
        "ReadOnly=true",
        "NoNewPrivileges=true",
        "DropCapability=all",
        "Network=none",
        "Volume=/var/lib/weft/apps/config/pump:/config:ro",
        "Restart=on-failure",
        "WantedBy=multi-user.target",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line} missing:\n{unit}");
    }
    assert!(!unit.contains("AddDevice") && !unit.contains("AddCapability"));
}

/// @relation(AGT-029, scope=function)
#[test]
fn grants_widen_the_sandbox_within_their_tier() {
    let unit = unit_file(
        "pump",
        "img",
        &grants(&[
            "tier:2",
            "vol:recordings",
            "raw:device=/dev/ttyUSB0",
            "raw:cap=NET_ADMIN",
            "raw:cap=CAP_SYS_TIME",
            "raw:network=host",
        ]),
        std::path::Path::new(CONFIG_DIR),
    )
    .unwrap();
    for line in [
        "Volume=weft-vol-recordings:/vol/recordings",
        "AddDevice=/dev/ttyUSB0",
        "AddCapability=CAP_NET_ADMIN",
        "AddCapability=CAP_SYS_TIME",
        "Network=host",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line} missing:\n{unit}");
    }
    assert!(!unit.contains("Network=none"));
    // Tier 1 is enough for a volume.
    assert!(
        unit_file(
            "pump",
            "img",
            &grants(&["tier:1", "vol:data"]),
            std::path::Path::new(CONFIG_DIR)
        )
        .is_ok()
    );
}

/// The tier is the ceiling the deployer was allowed to grant: above it, nothing runs.
/// @relation(AGT-029, scope=function)
#[test]
fn grants_above_the_granted_tier_fail_closed() {
    for (gs, why) in [
        (&["vol:data"][..], "needs tier 1, granted tier 0"),
        (
            &["tier:1", "raw:device=/dev/mem"][..],
            "needs tier 2, granted tier 1",
        ),
        (&["tier:1", "raw:network=host"][..], "needs tier 2"),
        (&["tier:3"][..], "`tier:3` is not supported"),
        (&["tier:two"][..], "is not supported"),
    ] {
        let err =
            unit_file("pump", "img", &grants(gs), std::path::Path::new(CONFIG_DIR)).unwrap_err();
        assert!(err.0.contains(why), "{gs:?}: {err:?}");
    }
}

/// Grants this backend does not implement, and malformed values, never start the app; a value
/// cannot add lines to the unit.
/// @relation(AGT-029, scope=function)
#[test]
fn unknown_or_malformed_grants_fail_closed() {
    for g in [
        "hw:led.status",
        "net:plc-line3",
        "pub:tel/pump/*",
        "secret:db",
        "raw:*",
        "raw:network=bridge",
        "raw:device=/etc/shadow",
        "raw:device=/dev/../etc/shadow",
        "raw:device=/dev/x\nExecStartPre=/bin/sh",
        "raw:cap=net_admin",
        "raw:cap=",
        "vol:../etc",
        "vol:Data",
        "vol:a\nb",
    ] {
        let mut gs = grants(&["tier:2"]);
        gs.push(g.to_owned());
        assert!(
            unit_file("pump", "img", &gs, std::path::Path::new(CONFIG_DIR)).is_err(),
            "{g:?} was accepted"
        );
    }
}

#[test]
fn the_loaded_image_is_read_from_podmans_output() {
    assert_eq!(
        loaded_image("Getting image source signatures\nLoaded image: localhost/pump:1\n"),
        Some("localhost/pump:1".into())
    );
    assert_eq!(
        loaded_image("Loaded image(s): sha256:abc,localhost/x:2\n"),
        Some("sha256:abc".into())
    );
    assert_eq!(loaded_image("Error: nothing\n"), None);
}

// --- Flows against fake executables -------------------------------------------------------

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A host with fake `podman` (images in a file) and `systemctl` (service states in files; a
/// restarted service fails when its unit's image is listed in `bad-images`).
struct Host {
    dir: PathBuf,
}

impl Host {
    fn new(name: &str) -> Host {
        let dir = std::env::temp_dir().join(format!("weft-podman-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["bin", "units", "state", "artifacts", "sources"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        for f in ["images", "bad-images", "calls"] {
            std::fs::write(dir.join(f), "").unwrap();
        }
        let d = dir.display();
        let script = |name: &str, body: String| {
            let path = dir.join("bin").join(name);
            std::fs::write(
                &path,
                format!("#!/bin/sh\necho \"{name} $*\" >> '{d}/calls'\n{body}"),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        script(
            "podman",
            format!(
                r#"case "$1" in
  image) grep -qx "$3" '{d}/images' ;;
  load) echo "Getting image source signatures"; echo "Loaded image: sha256:$(basename "$3" | cut -c8-19)" ;;
  tag) echo "$3" >> '{d}/images' ;;
  images) grep "^${{5#reference=}}:" '{d}/images' || true ;;
  rmi) grep -vx "$2" '{d}/images' > '{d}/images.tmp'; mv '{d}/images.tmp' '{d}/images' ;;
  *) exit 2 ;;
esac
"#
            ),
        );
        script(
            "systemctl",
            format!(
                r#"svc="$2"; unit="{d}/units/${{svc%.service}}.container"
case "$1" in
  daemon-reload) ;;
  is-active) cat "{d}/state/$svc" 2>/dev/null || echo inactive ;;
  restart)
    image=$(sed -n 's/^Image=//p' "$unit")
    if grep -qx "$image" '{d}/bad-images'; then echo failed > "{d}/state/$svc"; else echo active > "{d}/state/$svc"; fi ;;
  stop) echo inactive > "{d}/state/$svc" ;;
  *) exit 2 ;;
esac
"#
            ),
        );
        Host { dir }
    }

    fn backend(&self) -> Podman {
        Podman::new(
            PodmanConfig {
                podman: self.dir.join("bin/podman"),
                systemctl: self.dir.join("bin/systemctl"),
                units: self.dir.join("units"),
                prefix: "app/".into(),
                start_timeout: Duration::from_secs(2),
                healthy_after: Duration::from_millis(300),
                weft_config: self.dir.join("weft-config"),
                config_root: self.dir.join("app-config"),
            },
            ArtifactStore::new(HostFs, self.dir.join("artifacts"), 1 << 20),
        )
    }

    /// Stages an archive and returns its digest.
    fn archive(podman: &Podman, bytes: &[u8]) -> [u8; 32] {
        let digest = sha256(bytes);
        podman.store().put(bytes, &digest).unwrap();
        digest
    }

    fn unit(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(unit_path(&self.dir.join("units"), name)).ok()
    }

    fn images(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("images"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn calls(&self, prefix: &str) -> usize {
        std::fs::read_to_string(self.dir.join("calls"))
            .unwrap()
            .lines()
            .filter(|l| l.starts_with(prefix))
            .count()
    }

    fn state(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("state/weft-{name}.service")))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }
}

struct Gates {
    inhibited: bool,
}

impl GateEnv for Gates {
    fn utc_minute(&self) -> Option<u16> {
        None
    }
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        Ok(if self.inhibited {
            vec!["batch (running)".into()]
        } else {
            Vec::new()
        })
    }
}

const OPEN: Gates = Gates { inhibited: false };

fn tag(digest: &[u8; 32]) -> String {
    format!("localhost/weft/pump:{}", &weft_executor::hex(digest)[..12])
}

/// @relation(AGT-029, scope=function)
#[test]
fn an_app_is_installed_updated_and_removed() {
    let _serial = serial();
    let host = Host::new("lifecycle");
    let mut podman = host.backend();
    let v1 = Host::archive(&podman, b"image v1");
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    let unit = host.unit("pump").unwrap();
    assert!(unit.contains(&format!("Image={}", tag(&v1))), "{unit}");
    assert_eq!(host.state("pump"), "active");
    assert_eq!(host.images(), vec![tag(&v1)]);

    // Again (at-least-once delivery): nothing loaded or restarted.
    let (loads, restarts) = (host.calls("podman load"), host.calls("systemctl restart"));
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    assert_eq!(host.calls("podman load"), loads);
    assert_eq!(host.calls("systemctl restart"), restarts);

    // Version 2 with a grant: new unit, the old image is dropped.
    let v2 = Host::archive(&podman, b"image v2");
    podman
        .install(
            "app/pump",
            &v2,
            &grants(&["tier:1", "vol:data"]),
            &Policy::default(),
            &OPEN,
        )
        .unwrap();
    let unit = host.unit("pump").unwrap();
    assert!(unit.contains(&format!("Image={}", tag(&v2))), "{unit}");
    assert!(unit.contains("Volume=weft-vol-data:/vol/data"), "{unit}");
    assert_eq!(host.images(), vec![tag(&v2)]);

    podman
        .remove("app/pump", &Policy::default(), &OPEN)
        .unwrap();
    assert_eq!(host.unit("pump"), None);
    assert_eq!(host.state("pump"), "inactive");
    assert_eq!(host.images(), Vec::<String>::new());
    // Removing what is not there is fine (at least once).
    podman
        .remove("app/pump", &Policy::default(), &OPEN)
        .unwrap();
}

/// A version that fails its health check is rolled back to the previous one and reported as
/// failed for good; a first install that fails is removed again.
/// @relation(AGT-029, scope=function)
#[test]
fn an_unhealthy_version_is_rolled_back() {
    let _serial = serial();
    let host = Host::new("rollback");
    let mut podman = host.backend();
    let v1 = Host::archive(&podman, b"image v1");
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    let good_unit = host.unit("pump").unwrap();

    let v2 = Host::archive(&podman, b"image v2 crashes");
    std::fs::write(host.dir.join("bad-images"), format!("{}\n", tag(&v2))).unwrap();
    let err = podman
        .install("app/pump", &v2, &[], &Policy::default(), &OPEN)
        .unwrap_err();
    assert!(err.permanent, "{err:?}");
    assert!(err.message.contains("failed its health check"), "{err:?}");
    assert!(
        err.message.contains("previous version runs again"),
        "{err:?}"
    );
    assert_eq!(host.unit("pump").unwrap(), good_unit);
    assert_eq!(host.state("pump"), "active");

    let host = Host::new("rollback-first");
    let mut podman = host.backend();
    let bad = Host::archive(&podman, b"image that crashes");
    std::fs::write(host.dir.join("bad-images"), format!("{}\n", tag(&bad))).unwrap();
    let err = podman
        .install("app/pump", &bad, &[], &Policy::default(), &OPEN)
        .unwrap_err();
    assert!(
        err.permanent && err.message.contains("stopped and removed"),
        "{err:?}"
    );
    assert_eq!(host.unit("pump"), None);
}

/// While the gate is closed the image is loaded but the running version is untouched.
/// @relation(AGT-025, AGT-029, scope=function)
#[test]
fn activation_waits_for_the_gate() {
    let _serial = serial();
    let host = Host::new("gate");
    let mut podman = host.backend();
    let v1 = Host::archive(&podman, b"image v1");
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    let v2 = Host::archive(&podman, b"image v2");
    let policy_bytes = cbor::encode(&Value::Array(vec![Value::map([(
        "gate",
        Value::text("no_inhibitors"),
    )])]))
    .unwrap();
    let policy = Policy::parse(Some(&policy_bytes));
    let err = podman
        .install("app/pump", &v2, &[], &policy, &Gates { inhibited: true })
        .unwrap_err();
    assert!(!err.permanent, "{err:?}");
    assert!(err.message.contains("waiting for activation"), "{err:?}");
    assert!(host.unit("pump").unwrap().contains(&tag(&v1)));
    assert!(host.images().contains(&tag(&v2)), "loaded ahead of time");

    podman
        .install("app/pump", &v2, &[], &policy, &OPEN)
        .unwrap();
    assert!(host.unit("pump").unwrap().contains(&tag(&v2)));

    let err = podman
        .remove("app/pump", &policy, &Gates { inhibited: true })
        .unwrap_err();
    assert!(
        !err.permanent && err.message.contains("waiting to remove"),
        "{err:?}"
    );
    assert!(host.unit("pump").is_some());
}

/// Nothing is loaded or started for grants that cannot be honoured or a bad name.
/// @relation(AGT-029, scope=function)
#[test]
fn refused_grants_and_names_start_nothing() {
    let _serial = serial();
    let host = Host::new("refused");
    let mut podman = host.backend();
    let v1 = Host::archive(&podman, b"image v1");
    let err = podman
        .install(
            "app/pump",
            &v1,
            &grants(&["hw:led.status"]),
            &Policy::default(),
            &OPEN,
        )
        .unwrap_err();
    assert!(
        err.permanent && err.message.contains("not supported"),
        "{err:?}"
    );
    let err = podman
        .install("app/Pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap_err();
    assert!(
        err.permanent && err.message.contains("not a valid app name"),
        "{err:?}"
    );
    assert_eq!(host.calls("podman"), 0);
    assert_eq!(host.calls("systemctl"), 0);
}

/// The app's configuration is mounted from its own directory: copied on install, updated when
/// it changes, and a running app is restarted to read it (only when it really changed).
/// @relation(AGT-034, scope=function)
#[test]
fn configuration_reaches_the_app() {
    let _serial = serial();
    let host = Host::new("config");
    let mut podman = host.backend();
    let weft = host.dir.join("weft-config/app");
    std::fs::create_dir_all(&weft).unwrap();
    std::fs::write(weft.join("pump.json"), "{\"rate\": 5}\n").unwrap();
    let mounted = host.dir.join("app-config/pump/config.json");

    let v1 = Host::archive(&podman, b"image v1");
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&mounted).unwrap(),
        "{\"rate\": 5}\n"
    );
    let unit = host.unit("pump").unwrap();
    let volume = format!(
        "Volume={}:/config:ro",
        host.dir.join("app-config/pump").display()
    );
    assert!(unit.lines().any(|l| l == volume), "{unit}");

    let restarts = host.calls("systemctl restart");
    podman.config_changed("app/pump").unwrap();
    assert_eq!(
        host.calls("systemctl restart"),
        restarts,
        "unchanged: no restart"
    );

    std::fs::write(weft.join("pump.json"), "{\"rate\": 7}\n").unwrap();
    podman.config_changed("app/pump").unwrap();
    assert_eq!(
        std::fs::read_to_string(&mounted).unwrap(),
        "{\"rate\": 7}\n"
    );
    assert_eq!(host.calls("systemctl restart"), restarts + 1);

    // An app without configuration still gets the directory, with an empty object.
    let host = Host::new("config-none");
    let mut podman = host.backend();
    let v1 = Host::archive(&podman, b"image v1");
    podman
        .install("app/pump", &v1, &[], &Policy::default(), &OPEN)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(host.dir.join("app-config/pump/config.json")).unwrap(),
        "{}\n"
    );
}
