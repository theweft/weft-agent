// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Activation gates (weft-design docs/24 §3.5, docs/08): when an installed update may take
//! effect. The policy comes signed in the deployment document; the verifier checks only its
//! shape (a list of alternatives, each naming its `gate`) and passes it on. The gate opens
//! when any one alternative is open:
//!
//! | `gate` | Fields | Open when |
//! |---|---|---|
//! | `window` | `from`, `to`: minutes after midnight UTC, 0 to 1439 | the time is in `[from, to)`, across midnight if `from > to` |
//! | `no_inhibitors` | none | no logind inhibitor lock blocks shutdown |
//!
//! No policy: open at once. A gate this executor does not know, or one with bad fields, never
//! opens, and the reason says so: a typo must not activate an update early.

use std::fmt;

use weft_verifier::cbor::{self, Limits, Value};

/// Minutes in a day.
const DAY: u16 = 24 * 60;

/// Limits for decoding a policy (the verifier already bounded it).
const POLICY_LIMITS: Limits = Limits {
    max_len: 4096,
    max_depth: 4,
    max_items: 256,
};

/// One alternative of an activation policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A daily UTC time window, `[from, to)` in minutes after midnight.
    Window {
        /// Start, inclusive.
        from: u16,
        /// End, exclusive; before `from` for a window across midnight.
        to: u16,
    },
    /// No inhibitor lock blocks shutdown.
    NoInhibitors,
    /// A gate that never opens here: unknown, or with bad fields.
    Never(String),
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Gate::Window { from, to } => write!(
                f,
                "window {:02}:{:02}-{:02}:{:02} UTC",
                from / 60,
                from % 60,
                to / 60,
                to % 60
            ),
            Gate::NoInhibitors => f.write_str("no inhibitor locks"),
            Gate::Never(why) => f.write_str(why),
        }
    }
}

/// What the gates look at on the device.
pub trait GateEnv {
    /// Minutes after midnight UTC now, or `None` if the clock cannot be trusted to say.
    fn utc_minute(&self) -> Option<u16>;

    /// Inhibitor locks that block shutdown (who and why), as logind lists them.
    ///
    /// # Errors
    ///
    /// When they cannot be listed; the gate then stays closed.
    fn shutdown_inhibitors(&self) -> Result<Vec<String>, String>;
}

/// An activation policy: alternatives, any one of which opens the gate.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Policy {
    /// The alternatives; empty means "immediately".
    pub gates: Vec<Gate>,
}

fn minute(value: Option<&Value>) -> Option<u16> {
    value?
        .as_int()
        .and_then(|m| u16::try_from(m).ok())
        .filter(|m| *m < DAY)
}

fn gate(value: &Value) -> Gate {
    let Some(name) = value.get("gate").and_then(Value::as_text) else {
        return Gate::Never("an alternative without a gate name".into());
    };
    match name {
        "window" => match (minute(value.get("from")), minute(value.get("to"))) {
            (Some(from), Some(to)) if from != to => Gate::Window { from, to },
            _ => Gate::Never("window needs from and to, minutes 0 to 1439, not equal".into()),
        },
        "no_inhibitors" => Gate::NoInhibitors,
        other => Gate::Never(format!("unknown gate `{other}`")),
    }
}

impl Policy {
    /// Parses the policy the verifier passed on (`None`: immediately). Malformed bytes give a
    /// policy that never opens.
    ///
    /// @relation(AGT-025, scope=function)
    pub fn parse(bytes: Option<&[u8]>) -> Self {
        let Some(bytes) = bytes else {
            return Self::default();
        };
        let gates = match cbor::decode(bytes, &POLICY_LIMITS) {
            Ok(Value::Array(items)) if !items.is_empty() => items.iter().map(gate).collect(),
            _ => vec![Gate::Never("malformed activation policy".into())],
        };
        Self { gates }
    }

    /// Whether the update may take effect now: `Ok` if any alternative is open, otherwise why
    /// each one is closed.
    ///
    /// # Errors
    ///
    /// The reasons, for the report.
    ///
    /// @relation(AGT-025, scope=function)
    pub fn check(&self, env: &impl GateEnv) -> Result<(), String> {
        if self.gates.is_empty() {
            return Ok(());
        }
        let mut closed = Vec::new();
        for gate in &self.gates {
            match gate {
                Gate::Window { from, to } => match env.utc_minute() {
                    Some(now) => {
                        let inside = if from < to {
                            (*from..*to).contains(&now)
                        } else {
                            now >= *from || now < *to
                        };
                        if inside {
                            return Ok(());
                        }
                        closed.push(format!("outside the {gate}"));
                    }
                    None => closed.push(format!("{gate}: the time is not known")),
                },
                Gate::NoInhibitors => match env.shutdown_inhibitors() {
                    Ok(locks) if locks.is_empty() => return Ok(()),
                    Ok(locks) => closed.push(format!("inhibited by {}", locks.join(", "))),
                    Err(e) => closed.push(format!("inhibitor locks unknown: {e}")),
                },
                Gate::Never(why) => closed.push(why.clone()),
            }
        }
        Err(closed.join("; "))
    }
}
