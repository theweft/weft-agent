// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The artifact store on the real filesystem, with a fixed amount of free space.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::io;
use std::path::{Path, PathBuf};

use weft_decider::{Fs, StdFs};
use weft_executor::artifacts::{ArtifactError, ArtifactStore, FreeSpace};
use weft_verifier::crypto::sha256;

#[derive(Clone)]
struct Disk {
    free: u64,
}

impl Fs for Disk {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        StdFs.read(path)
    }
    fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        StdFs.write_synced(path, bytes)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        StdFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        StdFs.sync_dir(dir)
    }
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        StdFs.list(dir)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        StdFs.remove(path)
    }
}

impl FreeSpace for Disk {
    fn available(&self, _dir: &Path) -> io::Result<u64> {
        Ok(self.free)
    }
}

fn store(name: &str, free: u64, max: u64) -> (ArtifactStore<Disk>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("weft-artifacts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    (ArtifactStore::new(Disk { free }, &dir, max), dir)
}

/// @relation(AGT-020, scope=function)
#[test]
fn stores_by_digest_and_checks_again_before_use() {
    let (store, dir) = store("roundtrip", 1000, 1000);
    let image = b"image v2".to_vec();
    let digest = sha256(&image);
    assert_eq!(store.read_verified(&digest), Err(ArtifactError::Missing));
    store.put(&image, &digest).unwrap();
    store.put(&image, &digest).unwrap(); // again: no-op
    assert_eq!(store.read_verified(&digest).unwrap(), image);
    assert!(store.path(&digest).starts_with(&dir));

    // Damaged on disk: refused and removed.
    std::fs::write(store.path(&digest), b"image v3").unwrap();
    assert_eq!(store.read_verified(&digest), Err(ArtifactError::Corrupt));
    assert!(!store.contains(&digest).unwrap());
}

/// @relation(AGT-020, scope=function)
#[test]
fn refuses_wrong_bytes_oversized_artifacts_and_full_disks_before_writing() {
    let (store, dir) = store("limits", 10, 6);
    let image = b"1234567".to_vec();
    let digest = sha256(&image);
    assert_eq!(store.put(b"other", &digest), Err(ArtifactError::Mismatch));
    assert_eq!(
        store.put(&image, &digest),
        Err(ArtifactError::TooLarge { size: 7, limit: 6 })
    );
    let (store, dir2) = store_with(&dir, 3, 100);
    assert_eq!(
        store.put(&image, &digest),
        Err(ArtifactError::NoSpace {
            needed: 7,
            available: 3
        })
    );
    assert!(
        std::fs::read_dir(&dir2).unwrap().next().is_none(),
        "nothing written"
    );
}

fn store_with(dir: &Path, free: u64, max: u64) -> (ArtifactStore<Disk>, PathBuf) {
    (
        ArtifactStore::new(Disk { free }, dir, max),
        dir.to_path_buf(),
    )
}

/// @relation(AGT-020, scope=function)
#[test]
fn retain_keeps_only_what_is_needed() {
    let (store, dir) = store("retain", 1000, 1000);
    let (a, b) = (b"slot a".to_vec(), b"slot b".to_vec());
    store.put(&a, &sha256(&a)).unwrap();
    store.put(&b, &sha256(&b)).unwrap();
    std::fs::write(dir.join("notes.txt"), b"not ours").unwrap();
    store.retain(&[sha256(&b)]).unwrap();
    assert!(!store.contains(&sha256(&a)).unwrap());
    assert!(store.contains(&sha256(&b)).unwrap());
    assert!(dir.join("notes.txt").exists(), "foreign files stay");
}
