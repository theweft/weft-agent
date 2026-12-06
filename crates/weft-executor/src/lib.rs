// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! The executor's L2 parts (weft-design docs/24): a content-addressed [artifact
//! store](artifacts) and [OS updates](os_update) that survive power cuts and reboots, wait for
//! their [activation gates](gates), confirm after a health check and roll back otherwise.
//!
//! Backends (`SWUpdate` first) implement [`os_update::OsBackend`]; this crate holds the state
//! machine, which is tested against a fake backend and a fake bootloader with power cuts.

pub mod artifacts;
pub mod gates;
pub mod os_update;
#[cfg(unix)]
pub mod podman;
pub mod swupdate;

/// SHA-256 of an artifact's bytes.
pub type Digest = [u8; 32];

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
