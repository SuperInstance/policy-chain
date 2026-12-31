//! Two-run determinism.
//!
//! The same inputs must produce the same chain, the same ruling and the
//! same rendered trail, every time. And a second engine over the same chain
//! must see the same history the first one wrote.

mod common;

use policy_chain::{CertificationFault, PolicyEngine, SequenceVerdict};

/// The control chain with its governance decision written on it.
fn build() -> PolicyEngine {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
    engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    engine
}

#[test]
fn two_runs_produce_the_same_chain_and_the_same_ruling() {
    let first = build();
    let second = build();
    assert_eq!(first.ledger().root(), second.ledger().root());
    assert_eq!(first.ledger().len(), second.ledger().len());
    assert_eq!(first.render(), second.render());
    assert_eq!(
        first.decisions()[0].payload_digest,
        second.decisions()[0].payload_digest
    );
    assert_eq!(first.decisions()[0].head, second.decisions()[0].head);
    assert_eq!(first.decisions()[0].verdict, second.decisions()[0].verdict);
}

#[test]
fn a_second_engine_over_the_same_chain_sees_the_same_history() {
    let first = build();
    let chain = first.ledger().clone();
    let second = PolicyEngine::with_ledger("governance-bot", vec![common::phi_exfil_rule()], chain)
        .expect("a valid policy");
    // The new engine reads the actions that were already recorded, so it
    // reaches the same breach.
    assert!(second.evaluate().is_breach());
    // But it did not write the decision that is on the chain, so that record
    // is unvouched for and certification says so.
    assert_eq!(
        second.certify(),
        Err(CertificationFault::UnstructuredDecision { seq: 2 })
    );
}

#[test]
fn a_second_engine_over_the_same_chain_writes_the_same_next_head() {
    let first = build();
    let chain = first.ledger().clone();
    let mut second =
        PolicyEngine::with_ledger("governance-bot", vec![common::phi_exfil_rule()], chain)
            .expect("a valid policy");
    let first_next = first
        .ledger()
        .get(first.ledger().len() - 1)
        .expect("the last record")
        .head;
    assert_eq!(second.ledger().root(), first_next);
    let verdict = second.evaluate();
    second
        .decide(verdict, common::ts(common::T0 + 3))
        .expect("the decision lands");
    assert!(second.ledger().root() != first_next);
}

#[test]
fn the_verdict_of_the_same_chain_is_the_same_every_time() {
    for _ in 0..8 {
        let engine = common::violating_engine();
        assert_eq!(
            engine.evaluate(),
            SequenceVerdict::Breach {
                rule_id: "PHI-EXFIL",
                witness: vec![0, 1],
            }
        );
    }
}
