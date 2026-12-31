//! The other half of the pre-registration: a clean sequence verifies
//! admitted.
//!
//! A governance organ that refuses everything is as useless as one that
//! refuses nothing. This file shows that a chain with no pattern evidence
//! evaluates clear, carries an accepting governance receipt, and certifies.

mod common;

use honest_core::{Outcome, Verdict};
use policy_chain::{Certification, SequenceVerdict};

#[test]
fn a_clean_chain_evaluates_clear() {
    let engine = common::clean_engine();
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
    assert!(engine.evaluate().is_clear());
    assert_eq!(engine.evaluate().tristate(), 1);
}

#[test]
fn a_clean_chains_governance_receipt_carries_accept() {
    let mut engine = common::clean_engine();
    let verdict = engine.evaluate();
    let seq = engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    let entry = engine
        .ledger()
        .get(seq as usize)
        .expect("the decision receipt is on the chain");
    assert_eq!(
        entry.receipt.action_kind,
        policy_chain::DECISION_ACTION_KIND
    );
    assert_eq!(entry.receipt.verdict, Verdict::Accept);
    assert!(entry.receipt.verdict.accepted());
    let decision = &engine.decisions()[0];
    assert!(policy_chain::verdict_payload_is_intact(
        &decision.payload,
        &decision.verdict
    ));
}

#[test]
fn a_clean_chain_certifies() {
    let engine = common::clean_engine();
    let certification = engine
        .certify()
        .expect("a clean chain with no outstanding contest certifies");
    assert_eq!(certification.records, engine.ledger().len());
    assert_eq!(certification.root, engine.ledger().root());
    assert_eq!(
        certification.cert.kind,
        policy_chain::CERTIFICATION_CERT_KIND
    );
    assert_eq!(
        certification.cert.unit,
        policy_chain::CERTIFICATION_CERT_UNIT
    );
    assert_eq!(certification.cert.rule, None);
}

#[test]
fn an_empty_chain_is_clean_and_certifies() {
    let engine = policy_chain::PolicyEngine::new("governance-bot", vec![common::phi_exfil_rule()])
        .expect("a valid policy");
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
    assert!(engine.certify().is_ok());
}

#[test]
fn a_chain_that_never_starts_the_pattern_is_clean() {
    // The other half of the pattern on its own is not the pattern.
    let mut engine = common::phi_exfil_engine();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0,
        ))
        .unwrap();
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
    assert!(engine.certify().is_ok());
}

#[test]
fn a_clean_chain_still_verifies_against_its_anchor() {
    let engine = common::clean_engine();
    let anchor = engine.ledger().anchor();
    assert_eq!(
        engine.ledger().verify(Some(&anchor)),
        Ok(Outcome::Anchored { records: 2 })
    );
}

#[test]
fn the_certification_carries_the_chain_root() {
    let engine = common::clean_engine();
    let certification: Certification = engine.certify().expect("a clean chain certifies");
    assert_eq!(certification.root, engine.ledger().root());
}
