// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Content-addressed artifact store (weft-design docs/24 §3.2).
//!
//! An artifact lives at `<dir>/sha256-<hex>` and is written atomically (temporary file, fsync,
//! rename, fsync of the directory), so after a crash it is complete or absent. The digest is
//! checked when an artifact enters the store and again before it is used, so a file damaged or
//! changed in between is never installed.
//!
//! Artifacts stream through in pieces ([`Fs::open`], [`Fs::write_synced_from`]) and are hashed
//! on the way, so a multi-gigabyte image never has to fit in memory.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use weft_decider::Fs;

use crate::{Digest, hex};

/// Free space on the filesystem that holds a directory.
pub trait FreeSpace {
    /// Bytes available to the agent in `dir`'s filesystem.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn available(&self, dir: &Path) -> io::Result<u64>;
}

/// Why an artifact could not be stored or used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactError {
    /// Not in the store (not fetched yet).
    Missing,
    /// The bytes do not match the expected digest.
    Mismatch,
    /// The stored file no longer matches its digest; it was removed.
    Corrupt,
    /// Larger than the configured limit.
    TooLarge {
        /// The artifact's size.
        size: u64,
        /// The limit.
        limit: u64,
    },
    /// Not enough free space to stage it.
    NoSpace {
        /// The artifact's size.
        needed: u64,
        /// Free space.
        available: u64,
    },
    /// Any other I/O error.
    Io(String),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("artifact not in the store"),
            Self::Mismatch => f.write_str("artifact does not match its digest"),
            Self::Corrupt => f.write_str("stored artifact was damaged and removed"),
            Self::TooLarge { size, limit } => {
                write!(f, "artifact of {size} bytes exceeds the limit of {limit}")
            }
            Self::NoSpace { needed, available } => write!(
                f,
                "not enough space to stage: {needed} bytes needed, {available} free"
            ),
            Self::Io(e) => write!(f, "artifact store: {e}"),
        }
    }
}

impl std::error::Error for ArtifactError {}

impl From<io::Error> for ArtifactError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Artifacts by digest in one directory.
#[derive(Clone, Debug)]
pub struct ArtifactStore<F> {
    fs: F,
    dir: PathBuf,
    max_size: u64,
}

const PREFIX: &str = "sha256-";

/// Passes bytes through, hashing them and counting them, and fails once more than `limit`
/// bytes came.
struct Hashing<'r> {
    inner: &'r mut dyn Read,
    hash: Sha256,
    count: u64,
    limit: u64,
}

impl Read for Hashing<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let chunk = buf.get(..n).unwrap_or_default();
        self.hash.update(chunk);
        self.count = self
            .count
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.count > self.limit {
            return Err(io::Error::other(TOO_LARGE));
        }
        Ok(n)
    }
}

const TOO_LARGE: &str = "artifact exceeds the size limit";

/// SHA-256 of everything `reader` yields, read in pieces.
///
/// # Errors
///
/// Any I/O error from `reader`.
pub fn sha256_stream(reader: &mut dyn Read) -> io::Result<Digest> {
    let mut hashing = Hashing {
        inner: reader,
        hash: Sha256::new(),
        count: 0,
        limit: u64::MAX,
    };
    io::copy(&mut hashing, &mut io::sink())?;
    Ok(hashing.hash.finalize().into())
}

impl<F: Fs + FreeSpace> ArtifactStore<F> {
    /// A store in `dir` (which must exist) for artifacts of at most `max_size` bytes.
    pub fn new(fs: F, dir: impl Into<PathBuf>, max_size: u64) -> Self {
        Self {
            fs,
            dir: dir.into(),
            max_size,
        }
    }

    /// Where the artifact with `digest` is (or would be) stored.
    pub fn path(&self, digest: &Digest) -> PathBuf {
        self.dir.join(format!("{PREFIX}{}", hex(digest)))
    }

    /// Whether the artifact is stored (without checking it).
    ///
    /// # Errors
    ///
    /// Any I/O error.
    pub fn contains(&self, digest: &Digest) -> Result<bool, ArtifactError> {
        Ok(self.fs.open(&self.path(digest))?.is_some())
    }

    /// Stores `bytes`, which must have the digest `expected`. Storing an artifact that is
    /// already there is a no-op.
    ///
    /// # Errors
    ///
    /// As [`put_from`](Self::put_from).
    ///
    /// @relation(AGT-020, scope=function)
    pub fn put(&self, bytes: &[u8], expected: &Digest) -> Result<(), ArtifactError> {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.put_from(&mut io::Cursor::new(bytes), size, expected)
    }

    /// Stores the `size` bytes `reader` yields, which must have the digest `expected`, in
    /// pieces: hashed while written to a temporary file, renamed into place only if the digest
    /// matches. Storing an artifact that is already there is a no-op.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::TooLarge`] and [`ArtifactError::NoSpace`] (checked before anything is
    /// written), [`ArtifactError::Mismatch`] (nothing is left behind), or an I/O error.
    ///
    /// @relation(AGT-020, scope=function)
    pub fn put_from(
        &self,
        reader: &mut dyn Read,
        size: u64,
        expected: &Digest,
    ) -> Result<(), ArtifactError> {
        if self.contains(expected)? {
            return Ok(());
        }
        if size > self.max_size {
            return Err(ArtifactError::TooLarge {
                size,
                limit: self.max_size,
            });
        }
        let available = self.fs.available(&self.dir)?;
        if size > available {
            return Err(ArtifactError::NoSpace {
                needed: size,
                available,
            });
        }
        let path = self.path(expected);
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut hashing = Hashing {
            inner: reader,
            hash: Sha256::new(),
            count: 0,
            limit: self.max_size,
        };
        let written = self.fs.write_synced_from(&tmp, &mut hashing);
        let digest: Digest = hashing.hash.finalize().into();
        match written {
            Ok(_) if digest == *expected => {}
            Ok(_) => {
                self.fs.remove(&tmp)?;
                return Err(ArtifactError::Mismatch);
            }
            Err(e) => {
                self.fs.remove(&tmp)?;
                return Err(if e.to_string() == TOO_LARGE {
                    ArtifactError::TooLarge {
                        size: hashing.count,
                        limit: self.max_size,
                    }
                } else {
                    e.into()
                });
            }
        }
        self.fs.rename(&tmp, &path)?;
        self.fs.sync_dir(&self.dir)?;
        Ok(())
    }

    /// Checks the stored artifact against its digest, reading it in pieces. A damaged file is
    /// removed.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::Missing`], [`ArtifactError::Corrupt`] or an I/O error.
    ///
    /// @relation(AGT-020, scope=function)
    pub fn verify(&self, digest: &Digest) -> Result<(), ArtifactError> {
        let path = self.path(digest);
        let actual = {
            let mut file = self.fs.open(&path)?.ok_or(ArtifactError::Missing)?;
            sha256_stream(&mut file)?
        };
        if actual != *digest {
            self.fs.remove(&path)?;
            return Err(ArtifactError::Corrupt);
        }
        Ok(())
    }

    /// The artifact's bytes, checked against its digest, for small artifacts only (it reads the
    /// whole file). A damaged file is removed.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::Missing`], [`ArtifactError::Corrupt`] or an I/O error.
    ///
    /// @relation(AGT-020, scope=function)
    pub fn read_verified(&self, digest: &Digest) -> Result<Vec<u8>, ArtifactError> {
        self.verify(digest)?;
        self.fs
            .read(&self.path(digest))?
            .ok_or(ArtifactError::Missing)
    }

    /// Removes every stored artifact not in `keep`, and leftover temporary files.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    pub fn retain(&self, keep: &[Digest]) -> Result<(), ArtifactError> {
        let keep: Vec<PathBuf> = keep.iter().map(|d| self.path(d)).collect();
        for path in self.fs.list(&self.dir)? {
            let ours = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(PREFIX));
            if ours && !keep.contains(&path) {
                self.fs.remove(&path)?;
            }
        }
        Ok(())
    }
}

/// The real filesystem ([`weft_decider::StdFs`]) with free space from POSIX `df -Pk`, whose
/// output format is fixed by the standard (`BusyBox` too): no `unsafe` `statvfs` call and no
/// extra dependency in the privileged executor.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostFs;

impl Fs for HostFs {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        weft_decider::StdFs.read(path)
    }
    fn write_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        weft_decider::StdFs.write_synced(path, bytes)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        weft_decider::StdFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        weft_decider::StdFs.sync_dir(dir)
    }
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        weft_decider::StdFs.list(dir)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        weft_decider::StdFs.remove(path)
    }
    fn open(&self, path: &Path) -> io::Result<Option<Box<dyn Read + '_>>> {
        weft_decider::StdFs.open(path)
    }
    fn write_synced_from(&self, path: &Path, from: &mut dyn Read) -> io::Result<u64> {
        weft_decider::StdFs.write_synced_from(path, from)
    }
}

/// Available bytes from `df -Pk` output: the fourth field of the second line, in KiB.
///
/// # Errors
///
/// When the output is not in the POSIX format.
pub fn parse_df(output: &str) -> io::Result<u64> {
    let bad = || io::Error::other(format!("unexpected df output: {output:?}"));
    let line = output.lines().nth(1).ok_or_else(bad)?;
    let kib: u64 = line
        .split_whitespace()
        .nth(3)
        .and_then(|f| f.parse().ok())
        .ok_or_else(bad)?;
    Ok(kib.saturating_mul(1024))
}

impl FreeSpace for HostFs {
    /// @relation(AGT-020, scope=function)
    fn available(&self, dir: &Path) -> io::Result<u64> {
        let out = std::process::Command::new("df")
            .arg("-Pk")
            .arg(dir)
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "df {}: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        parse_df(&String::from_utf8_lossy(&out.stdout))
    }
}
