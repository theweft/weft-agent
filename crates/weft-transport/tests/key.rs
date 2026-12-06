// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Topic keys valid on every transport (weft-design docs/15 §3.4).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::assert_is_empty,
    missing_docs
)]

use weft_transport::{Key, KeyError, KeyPattern, MAX_DEPTH, MAX_KEY_LEN, MAX_SEGMENT};

/// @relation(AGT-009, scope=function)
#[test]
fn keys_follow_the_portable_charset() {
    assert!(Key::new("weft/acme/dev-042/tel/pump_1").is_ok());
    for bad in [
        "",
        "weft//x",
        "weft/Acme",
        "weft/a+b",
        "weft/#",
        "weft/a.b",
        "weft/*",
        "weft/@x",
        "weft/a b",
    ] {
        assert_eq!(Key::new(bad), Err(KeyError::InvalidSegment), "{bad}");
    }
}

/// @relation(AGT-009, scope=function)
#[test]
fn keys_are_bounded() {
    let segment = "a".repeat(MAX_SEGMENT);
    assert!(Key::new(&segment).is_ok());
    assert_eq!(
        Key::new(&"a".repeat(MAX_SEGMENT + 1)),
        Err(KeyError::InvalidSegment)
    );
    assert_eq!(
        Key::new(&vec!["a"; MAX_DEPTH + 1].join("/")),
        Err(KeyError::TooLong)
    );
    assert_eq!(Key::new(&"a/".repeat(MAX_KEY_LEN)), Err(KeyError::TooLong));
}

/// @relation(AGT-009, scope=function)
#[test]
fn prefixes_match_whole_segments() {
    let key = Key::new("weft/acme/sync/to/dev-a").unwrap();
    assert!(key.starts_with(&Key::new("weft/acme/sync").unwrap()));
    assert!(key.starts_with(&key));
    assert!(!key.starts_with(&Key::new("weft/acme/sy").unwrap()));
    assert!(
        !Key::new("weft/acme/sync/to/dev-ab")
            .unwrap()
            .starts_with(&key)
    );
}

/// Patterns: whole-segment `*` for exactly one segment, nothing else special.
/// @relation(AGT-009, scope=function)
#[test]
fn patterns_match_one_segment_per_star() {
    let p = KeyPattern::new("weft/acme/*/state/reported").unwrap();
    let key = |k: &str| Key::new(k).unwrap();
    assert!(p.matches(&key("weft/acme/pump-17/state/reported")));
    assert!(!p.matches(&key("weft/acme/state/reported")));
    assert!(!p.matches(&key("weft/acme/a/b/state/reported")));
    assert!(!p.matches(&key("weft/other/pump/state/reported")));
    assert!(!p.matches(&key("weft/acme/pump/state/reported/x")));
    assert!(
        KeyPattern::new("weft/acme/sync/all")
            .unwrap()
            .matches(&key("weft/acme/sync/all"))
    );
    for bad in ["weft/**", "weft/a*", "weft/*x", "weft//*", "weft/#", ""] {
        assert!(KeyPattern::new(bad).is_err(), "{bad}");
    }
}
