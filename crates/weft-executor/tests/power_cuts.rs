// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! OS updates through power cuts and reboots, on turmoil's simulated filesystem.
//!
//! A fake A/B backend and a fake bootloader keep their state (slots, update state, boot
//! counter) in files, so a power cut loses exactly what real storage would lose: whatever was
//! not synced. Each run installs one image (good, failing its health check, or hanging before
//! weft starts) and cuts the power one to three times at random filesystem operations.
//!
//! Properties, for every seed:
//! - a good image ends `Confirmed` and running, with the bootloader idle;
//! - a bad or hanging image ends `RolledBack`, with the old image running;
//! - an image that fails its health check is never confirmed;
//! - the device never gets stuck (bounded number of boots);
//! - behind an activation gate (an app holding an inhibitor lock for some rounds), the new slot
//!   is never armed before the gate opens, power cuts while waiting included.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::panic,
    missing_docs
)]

use std::cell::{Cell, RefCell};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use turmoil::fs::shim::std::fs as simfs;
use weft_decider::{Fs, write_atomic};
use weft_executor::artifacts::{ArtifactStore, FreeSpace};
use weft_executor::gates::{Gate, GateEnv, Policy};
use weft_executor::os_update::{BootState, Host, OsBackend, OsUpdater, Phase, Progress};
use weft_verifier::crypto::sha256;

const BOOT_LIMIT: u32 = 3;
const ENV: &str = "/boot/env";

/// turmoil's filesystem; operations fail once the power budget is spent.
#[derive(Clone)]
struct SimFs {
    budget: Rc<Cell<Option<u32>>>,
}

impl SimFs {
    fn spend(&self) -> io::Result<()> {
        match self.budget.get() {
            Some(0) => Err(io::Error::other("power cut")),
            Some(n) => {
                self.budget.set(Some(n - 1));
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// A filesystem that never loses power (the bootloader's own, redundant environment).
    fn steady() -> Self {
        Self {
            budget: Rc::new(Cell::new(None)),
        }
    }
}

impl Fs for SimFs {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        self.spend()?;
        match simfs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.spend()?;
        let mut file = simfs::File::create(path)?;
        file.write_all(bytes)?;
        self.spend()?;
        file.sync_all()
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.spend()?;
        simfs::rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.spend()?;
        simfs::sync_dir(dir)
    }
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        let mut out: Vec<PathBuf> = simfs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<io::Result<_>>()?;
        out.sort();
        Ok(out)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        self.spend()?;
        match simfs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

impl FreeSpace for SimFs {
    fn available(&self, _dir: &Path) -> io::Result<u64> {
        Ok(1 << 20)
    }
}

/// The bootloader's environment, as U-Boot with `SWUpdate` keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Env {
    active: char,
    /// `SWUpdate`'s `ustate`: 0 ok, 1 installed (armed), 2 testing, 3 failed.
    ustate: u8,
    bootcount: u32,
}

impl Env {
    fn load(fs: &SimFs) -> io::Result<Env> {
        let Some(bytes) = fs.read(Path::new(ENV))? else {
            return Ok(Env {
                active: 'a',
                ustate: 0,
                bootcount: 0,
            });
        };
        let text = String::from_utf8(bytes).unwrap();
        let mut parts = text.split(' ');
        Ok(Env {
            active: parts.next().unwrap().chars().next().unwrap(),
            ustate: parts.next().unwrap().parse().unwrap(),
            bootcount: parts.next().unwrap().parse().unwrap(),
        })
    }
    fn save(self, fs: &SimFs) -> io::Result<()> {
        let text = format!("{} {} {}", self.active, self.ustate, self.bootcount);
        write_atomic(fs, Path::new(ENV), text.as_bytes())
    }
    fn inactive(self) -> char {
        if self.active == 'a' { 'b' } else { 'a' }
    }
}

fn slot(name: char) -> PathBuf {
    PathBuf::from(format!("/boot/slot-{name}"))
}

/// What the bootloader does at power-on; returns the image it boots.
fn bootloader() -> Vec<u8> {
    let fs = SimFs::steady();
    let mut env = Env::load(&fs).unwrap();
    match env.ustate {
        1 => {
            env.active = env.inactive();
            env.ustate = 2;
            env.bootcount = 1;
        }
        2 if env.bootcount >= BOOT_LIMIT => {
            env.active = env.inactive();
            env.ustate = 3;
            env.bootcount = 0;
        }
        2 => env.bootcount += 1,
        _ => {}
    }
    env.save(&fs).unwrap();
    fs.read(&slot(env.active)).unwrap().unwrap()
}

struct FakeBackend {
    fs: SimFs,
    gate: GateStory,
}

/// The activation gate's story across boots: how many more checks an inhibitor lock is held
/// for, whether the gate has opened, and whether a slot was armed before it did.
#[derive(Clone, Default)]
struct GateStory {
    inhibited: Rc<Cell<u32>>,
    opened: Rc<Cell<bool>>,
    armed_early: Rc<Cell<bool>>,
}

impl OsBackend for FakeBackend {
    fn install(&mut self, artifact: &Path) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        let bytes = self.fs.read(artifact).map_err(e)?.ok_or("no artifact")?;
        let mut env = Env::load(&self.fs).map_err(e)?;
        self.fs
            .write_synced(&slot(env.inactive()), &bytes)
            .map_err(e)?;
        env.ustate = 0;
        env.bootcount = 0;
        env.save(&self.fs).map_err(e)
    }
    fn arm(&mut self) -> Result<(), String> {
        if !self.gate.opened.get() {
            self.gate.armed_early.set(true);
        }
        let mut env = Env::load(&self.fs).map_err(|e| e.to_string())?;
        env.ustate = 1;
        env.save(&self.fs).map_err(|e| e.to_string())
    }
    fn boot_state(&self) -> Result<BootState, String> {
        Ok(
            match Env::load(&self.fs).map_err(|e| e.to_string())?.ustate {
                0 => BootState::Idle,
                1 => BootState::Pending,
                2 => BootState::Testing,
                _ => BootState::FellBack,
            },
        )
    }
    fn confirm(&mut self) -> Result<(), String> {
        let mut env = Env::load(&self.fs).map_err(|e| e.to_string())?;
        env.ustate = 0;
        env.bootcount = 0;
        env.save(&self.fs).map_err(|e| e.to_string())
    }
    fn reject(&mut self) -> Result<(), String> {
        let mut env = Env::load(&self.fs).map_err(|e| e.to_string())?;
        env.bootcount = BOOT_LIMIT;
        env.save(&self.fs).map_err(|e| e.to_string())
    }
}

/// Every health check: the running image and whether it passed.
type HealthLog = Rc<RefCell<Vec<(Vec<u8>, bool)>>>;

/// What the device ended with: the update's phase, the bootloader state, the running image.
type Final = (Option<Phase>, Env, Vec<u8>);

struct FakeHost {
    running: Vec<u8>,
    reboot: Rc<Cell<bool>>,
    health_checks: HealthLog,
    gate: GateStory,
}

impl GateEnv for FakeHost {
    fn utc_minute(&self) -> Option<u16> {
        Some(0)
    }
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        let left = self.gate.inhibited.get();
        if left > 0 {
            self.gate.inhibited.set(left - 1);
            Ok(vec!["batch (a run is in progress)".into()])
        } else {
            self.gate.opened.set(true);
            Ok(Vec::new())
        }
    }
}

impl Host for FakeHost {
    fn reboot(&mut self) {
        self.reboot.set(true);
    }
    fn health_check(&mut self) -> Result<(), String> {
        let ok = self.running.starts_with(b"good");
        self.health_checks
            .borrow_mut()
            .push((self.running.clone(), ok));
        if ok {
            Ok(())
        } else {
            Err("pump.service failed".into())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Good,
    Bad,
    Hang,
}

#[derive(Debug)]
struct Outcome {
    phase: Option<Phase>,
    running: Vec<u8>,
    env: Env,
    boots: u32,
    confirmed_unhealthy: bool,
    armed_early: bool,
}

fn rng(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    move |n| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    }
}

/// One update of `kind`, with an inhibitor lock held for the first `inhibited` gate checks (0:
/// no gate).
#[allow(clippy::too_many_lines)]
fn run(seed: u64, kind: Kind, inhibited: u32) -> Outcome {
    let mut next = rng(seed);
    let image: Vec<u8> = match kind {
        Kind::Good => b"good v2".to_vec(),
        Kind::Bad => b"bad v2".to_vec(),
        Kind::Hang => b"hang v2".to_vec(),
    };
    let digest = sha256(&image);
    let mut cuts: Vec<u32> = (0..=next(3)).map(|_| 3 + next(40) as u32).collect();
    let budget = Rc::new(Cell::new(Some(cuts.remove(0))));
    let reboot = Rc::new(Cell::new(false));
    let crashed = Rc::new(Cell::new(false));
    let done: Rc<RefCell<Option<Final>>> = Rc::new(RefCell::new(None));
    let health_checks = Rc::new(RefCell::new(Vec::new()));
    let boots = Rc::new(Cell::new(0u32));
    let gate = GateStory::default();
    gate.inhibited.set(inhibited);
    gate.opened.set(inhibited == 0);
    let policy = if inhibited == 0 {
        Policy::default()
    } else {
        Policy {
            gates: vec![Gate::NoInhibitors],
        }
    };

    let mut builder = turmoil::Builder::new();
    builder
        .simulation_duration(Duration::from_secs(600))
        .tick_duration(Duration::from_millis(1))
        .rng_seed(seed);
    builder.fs().sync_probability(next(30) as f64 / 100.0);
    let mut sim = builder.build();

    {
        let (budget, reboot, crashed, done, health_checks, boots, gate, policy) = (
            budget.clone(),
            reboot.clone(),
            crashed.clone(),
            done.clone(),
            health_checks.clone(),
            boots.clone(),
            gate.clone(),
            policy.clone(),
        );
        sim.host("device", move || {
            let fs = SimFs {
                budget: budget.clone(),
            };
            let (reboot, crashed, done, health_checks, boots, gate, policy) = (
                reboot.clone(),
                crashed.clone(),
                done.clone(),
                health_checks.clone(),
                boots.clone(),
                gate.clone(),
                policy.clone(),
            );
            let image = image.clone();
            let budget = budget.clone();
            async move {
                if !simfs::exists("/boot") {
                    // Factory state: image v1 in slot A, durably.
                    for dir in ["/boot", "/var/lib/weft/artifacts"] {
                        simfs::create_dir_all(dir)?;
                    }
                    let steady = SimFs::steady();
                    steady.write_synced(&slot('a'), b"good v1")?;
                    steady.sync_dir(Path::new("/var/lib/weft"))?;
                    steady.sync_dir(Path::new("/var/lib"))?;
                    steady.sync_dir(Path::new("/boot"))?;
                    steady.sync_dir(Path::new("/"))?;
                }
                boots.set(boots.get() + 1);
                let running = bootloader();
                if running.starts_with(b"hang") {
                    // Hangs before weft starts; the watchdog resets the board.
                    crashed.set(true);
                    return Ok(());
                }
                let artifacts = ArtifactStore::new(fs.clone(), "/var/lib/weft/artifacts", 1 << 16);
                // The transport (re)fetches the artifact until it is stored.
                artifacts
                    .put(&image, &digest)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let host = FakeHost {
                    running,
                    reboot: reboot.clone(),
                    health_checks,
                    gate: gate.clone(),
                };
                let backend = FakeBackend {
                    fs: fs.clone(),
                    gate,
                };
                let mut updater = OsUpdater::open(
                    fs.clone(),
                    "/var/lib/weft/os-update",
                    artifacts,
                    backend,
                    host,
                )
                .map_err(|e| io::Error::other(e.message))?;
                if updater.resume().map_err(|e| io::Error::other(e.message))?
                    == Some(Progress::Rebooting)
                {
                    return Ok(());
                }
                // Rounds: while the gate is closed the agent tries again a little later.
                let result = loop {
                    let result = updater.install("os", &digest, &policy);
                    if budget.get() == Some(0) {
                        return Err("power cut".into());
                    }
                    if let Ok(Progress::Waiting(_)) = result {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    break result;
                };
                match result {
                    Ok(Progress::Rebooting | Progress::Waiting(_)) => {}
                    Ok(Progress::Confirmed) | Err(_) => {
                        let steady = SimFs::steady();
                        let env = Env::load(&steady)?;
                        let running = steady.read(&slot(env.active))?.unwrap_or_default();
                        let phase = updater.record("os").map(|r| r.phase);
                        *done.borrow_mut() = Some((phase, env, running));
                    }
                }
                Ok(())
            }
        });
    }
    sim.client("clock", async {
        tokio::time::sleep(Duration::from_secs(500)).await;
        Ok(())
    });

    loop {
        let cut = budget.get() == Some(0);
        if cut || reboot.get() || crashed.get() {
            sim.crash("device");
            if cut {
                budget.set(if cuts.is_empty() {
                    None
                } else {
                    Some(cuts.remove(0))
                });
            }
            reboot.set(false);
            crashed.set(false);
            assert!(boots.get() < 40, "seed {seed} {kind:?}: stuck");
            sim.bounce("device");
        }
        if let Some((phase, env, running)) = done.borrow_mut().take() {
            let confirmed_unhealthy =
                health_checks.borrow().iter().any(|(_, ok)| !ok) && phase == Some(Phase::Confirmed);
            return Outcome {
                phase,
                running,
                env,
                boots: boots.get(),
                confirmed_unhealthy,
                armed_early: gate.armed_early.get(),
            };
        }
        // An error is the device stopping at a power cut; keep stepping.
        if let Ok(true) = sim.step() {
            panic!("seed {seed} {kind:?}: simulation ended before the update finished");
        }
    }
}

fn seeds() -> u64 {
    std::env::var("WEFT_POWER_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200)
}

/// @relation(AGT-021, AGT-022, scope=function)
#[test]
fn a_good_image_is_confirmed_through_power_cuts() {
    for seed in 0..seeds() {
        let o = run(seed, Kind::Good, 0);
        assert_eq!(o.phase, Some(Phase::Confirmed), "seed {seed}: {o:?}");
        assert_eq!(o.running, b"good v2", "seed {seed}: {o:?}");
        assert_eq!(o.env.ustate, 0, "seed {seed}: {o:?}");
    }
}

/// @relation(AGT-022, scope=function)
#[test]
fn an_image_failing_its_health_check_rolls_back() {
    for seed in 0..seeds() {
        let o = run(seed, Kind::Bad, 0);
        assert_eq!(o.phase, Some(Phase::RolledBack), "seed {seed}: {o:?}");
        assert_eq!(o.running, b"good v1", "seed {seed}: {o:?}");
        assert!(!o.confirmed_unhealthy, "seed {seed}: {o:?}");
    }
}

/// @relation(AGT-022, scope=function)
#[test]
fn an_image_that_hangs_before_weft_runs_is_rolled_back_by_the_bootloader() {
    for seed in 0..seeds() {
        let o = run(seed, Kind::Hang, 0);
        assert_eq!(o.phase, Some(Phase::RolledBack), "seed {seed}: {o:?}");
        assert_eq!(o.running, b"good v1", "seed {seed}: {o:?}");
        assert!(o.boots > BOOT_LIMIT, "seed {seed}: {o:?}");
    }
}

/// An app holds an inhibitor lock for 1 to 5 gate checks, with power cuts on the way: the slot
/// is armed only after the gate opens, and the update then completes.
/// @relation(AGT-025, scope=function)
#[test]
fn a_gated_update_is_not_armed_before_its_gate_opens() {
    for seed in 0..seeds() {
        let o = run(seed, Kind::Good, 1 + (seed % 5) as u32);
        assert!(
            !o.armed_early,
            "seed {seed}: armed before the gate opened: {o:?}"
        );
        assert_eq!(o.phase, Some(Phase::Confirmed), "seed {seed}: {o:?}");
        assert_eq!(o.running, b"good v2", "seed {seed}: {o:?}");
    }
}
