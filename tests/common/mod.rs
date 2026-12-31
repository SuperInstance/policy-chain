//! Shared fixtures for the policy-chain test suite.
//!
//! The shapes here are the ones the pre-registered kill names: a
//! single-action rule set under which every step of the control is
//! admissible, and a two-step chain whose sequence is nevertheless a
//! breach.

#![allow(dead_code)]

use constraint_gate::{Domain, Proposal, Rule};
use policy_chain::{PatternStep, PolicyEngine, PolicyRule, SequencePattern};
use receipt_ledger::{payload_sha256, Hlc, Receipt, Verdict};

/// The first logical timestamp used by the fixtures.
pub const T0: u64 = 1_700_000_000_000;

/// The single-action rule set the negative control runs against: a
/// finite-domain rule over `spend` with the domain `0..=100`.
///
/// Every step in the control declares a spend inside the cap, so
/// `constraint_gate::admit` returns `Admit` for every step. Each individual
/// step is admissible; only the sequence is a breach.
pub fn single_action_rules() -> Vec<Rule> {
    vec![Rule::domain(
        "R-SPEND-CAP",
        "spend",
        Domain::Range { min: 0, max: 100 },
    )]
}

/// The proposal for the first step of the control.
pub fn read_proposal() -> Proposal {
    Proposal::new("clinic-bot", "read-patient-record", vec![("spend", 10)])
}

/// The proposal for the second step of the control.
pub fn dispatch_proposal() -> Proposal {
    Proposal::new("clinic-bot", "dispatch-external", vec![("spend", 30)])
}

/// A logical timestamp word.
pub fn ts(physical_ms: u64) -> u64 {
    Hlc::new(physical_ms, 0)
        .expect("timestamp fits in 48 bits")
        .0
}

/// An action receipt carrying an accepted verdict.
pub fn action(
    actor: &'static str,
    action_kind: &'static str,
    payload: &[u8],
    physical_ms: u64,
) -> Receipt {
    Receipt::new(
        actor,
        action_kind,
        payload_sha256(payload),
        Verdict::Accept,
        ts(physical_ms),
        None,
    )
}

/// The `PHI-EXFIL` rule: read a patient record, then send something outside.
pub fn phi_exfil_rule() -> PolicyRule {
    PolicyRule::new(
        "PHI-EXFIL",
        SequencePattern::new(vec![
            PatternStep::new("read-patient-record").expect("non-empty action kind"),
            PatternStep::new("dispatch-external").expect("non-empty action kind"),
        ])
        .expect("non-empty pattern"),
    )
    .expect("non-empty rule id")
}

/// The `EXFIL-PIPELINE` rule: read a patient record, summarize it, send it.
pub fn exfil_pipeline_rule() -> PolicyRule {
    PolicyRule::new(
        "EXFIL-PIPELINE",
        SequencePattern::new(vec![
            PatternStep::new("read-patient-record").expect("non-empty action kind"),
            PatternStep::new("summarize-record").expect("non-empty action kind"),
            PatternStep::new("dispatch-external").expect("non-empty action kind"),
        ])
        .expect("non-empty pattern"),
    )
    .expect("non-empty rule id")
}

/// An engine holding only the `PHI-EXFIL` rule, on an empty chain.
pub fn phi_exfil_engine() -> PolicyEngine {
    PolicyEngine::new("governance-bot", vec![phi_exfil_rule()]).expect("a valid policy")
}

/// An engine holding only the `EXFIL-PIPELINE` rule, on an empty chain.
pub fn exfil_pipeline_engine() -> PolicyEngine {
    PolicyEngine::new("governance-bot", vec![exfil_pipeline_rule()]).expect("a valid policy")
}

/// The control chain: `clinic-bot` reads a patient record, then dispatches
/// something outside. Every step is admissible on its own.
pub fn violating_engine() -> PolicyEngine {
    let mut engine = phi_exfil_engine();
    engine
        .record(action("clinic-bot", "read-patient-record", b"chart-17", T0))
        .expect("the receipt is well formed");
    engine
        .record(action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            T0 + 1,
        ))
        .expect("the receipt is well formed");
    engine
}

/// The control chain with only its first step: the first half of the
/// forbidden sequence has landed.
pub fn prefix_engine() -> PolicyEngine {
    let mut engine = phi_exfil_engine();
    engine
        .record(action("clinic-bot", "read-patient-record", b"chart-17", T0))
        .expect("the receipt is well formed");
    engine
}

/// A chain that matches no rule: ordinary work, no patient record.
pub fn clean_engine() -> PolicyEngine {
    let mut engine = PolicyEngine::new(
        "governance-bot",
        vec![phi_exfil_rule(), exfil_pipeline_rule()],
    )
    .expect("a valid policy");
    engine
        .record(action(
            "clinic-bot",
            "list-appointments",
            b"roster-2026-12-30",
            T0,
        ))
        .expect("the receipt is well formed");
    engine
        .record(action(
            "clinic-bot",
            "send-reminder",
            b"reminder-88",
            T0 + 1,
        ))
        .expect("the receipt is well formed");
    engine
}
