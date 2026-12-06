// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Activation gates: parsing the signed policy and opening it on the device's clock and locks.
#![allow(clippy::unwrap_used, missing_docs)]

use std::cell::Cell;

use weft_executor::gates::{Gate, GateEnv, Policy};
use weft_verifier::cbor::{self, Value};

struct Env {
    minute: Option<u16>,
    locks: Result<Vec<String>, String>,
    asked: Cell<u32>,
}

impl Env {
    fn at(minute: u16) -> Self {
        Env {
            minute: Some(minute),
            locks: Ok(Vec::new()),
            asked: Cell::new(0),
        }
    }
}

impl GateEnv for Env {
    fn utc_minute(&self) -> Option<u16> {
        self.minute
    }
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String> {
        self.asked.set(self.asked.get() + 1);
        self.locks.clone()
    }
}

fn policy(gates: Vec<Value>) -> Policy {
    Policy::parse(Some(&cbor::encode(&Value::Array(gates)).unwrap()))
}

fn window(from: i64, to: i64) -> Value {
    Value::map([
        ("gate", Value::text("window")),
        ("from", Value::Int(from)),
        ("to", Value::Int(to)),
    ])
}

fn no_inhibitors() -> Value {
    Value::map([("gate", Value::text("no_inhibitors"))])
}

/// @relation(AGT-025, scope=function)
#[test]
fn no_policy_opens_at_once() {
    assert_eq!(Policy::parse(None), Policy::default());
    let env = Env {
        minute: None,
        locks: Err("no logind".into()),
        asked: Cell::new(0),
    };
    assert!(Policy::parse(None).check(&env).is_ok());
    assert_eq!(env.asked.get(), 0);
}

/// @relation(AGT-025, scope=function)
#[test]
fn a_window_opens_inside_and_wraps_past_midnight() {
    let night = policy(vec![window(120, 240)]);
    assert_eq!(night.gates, vec![Gate::Window { from: 120, to: 240 }]);
    assert!(night.check(&Env::at(120)).is_ok());
    assert!(night.check(&Env::at(239)).is_ok());
    let closed = night.check(&Env::at(240)).unwrap_err();
    assert_eq!(closed, "outside the window 02:00-04:00 UTC");
    assert!(night.check(&Env::at(60)).is_err());

    let late = policy(vec![window(22 * 60, 6 * 60)]);
    assert!(late.check(&Env::at(23 * 60)).is_ok());
    assert!(late.check(&Env::at(0)).is_ok());
    assert!(late.check(&Env::at(5 * 60 + 59)).is_ok());
    assert!(late.check(&Env::at(12 * 60)).is_err());

    let unknown_time = Env {
        minute: None,
        ..Env::at(0)
    };
    assert!(
        night
            .check(&unknown_time)
            .unwrap_err()
            .contains("time is not known")
    );
}

/// @relation(AGT-025, scope=function)
#[test]
fn inhibitor_locks_close_their_gate_and_any_alternative_opens() {
    let gate = policy(vec![no_inhibitors()]);
    assert!(gate.check(&Env::at(0)).is_ok());
    let held = Env {
        locks: Ok(vec!["batch (run 17)".into()]),
        ..Env::at(600)
    };
    assert_eq!(
        gate.check(&held).unwrap_err(),
        "inhibited by batch (run 17)"
    );
    let unknown = Env {
        locks: Err("no logind".into()),
        ..Env::at(0)
    };
    assert!(gate.check(&unknown).is_err());

    // Either: the night window, or nothing inhibits.
    let either = policy(vec![window(120, 240), no_inhibitors()]);
    assert!(either.check(&Env::at(600)).is_ok());
    assert!(either.check(&held).is_err());
    let held_at_night = Env {
        locks: Ok(vec!["batch".into()]),
        ..Env::at(150)
    };
    assert!(either.check(&held_at_night).is_ok());
}

/// A gate this executor does not know, or one with bad fields, never opens: a typo must not
/// activate early. Another alternative can still open.
/// @relation(AGT-025, scope=function)
#[test]
fn unknown_and_malformed_gates_never_open() {
    let typo = policy(vec![Value::map([("gate", Value::text("no_inhibitor"))])]);
    assert_eq!(
        typo.check(&Env::at(0)).unwrap_err(),
        "unknown gate `no_inhibitor`"
    );
    for bad in [window(0, 0), window(-1, 10), window(0, 1440)] {
        assert!(policy(vec![bad]).check(&Env::at(0)).is_err());
    }
    let missing = Value::map([("gate", Value::text("window")), ("from", Value::Int(1))]);
    assert!(policy(vec![missing]).check(&Env::at(1)).is_err());
    assert!(Policy::parse(Some(b"not cbor")).check(&Env::at(0)).is_err());
    assert!(policy(Vec::new()).check(&Env::at(0)).is_err());

    let with_fallback = policy(vec![
        Value::map([("gate", Value::text("idle"))]),
        no_inhibitors(),
    ]);
    assert!(with_fallback.check(&Env::at(0)).is_ok());
}
