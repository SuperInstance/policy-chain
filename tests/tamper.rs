//! Tamper and forgery controls.
//!
//! Three separate things are checked here:
//!
//! - the chain's own tamper evidence still fires, and names the exact
//!   record it failed at;
//! - a record that lies about itself (a governance receipt pushed straight
//!   onto the chain, claiming everything is fine) does not launder the
//!   chain: certification refuses;
//! - the matcher is order-sensitive and is not fooled by a set of steps in
//!   the wrong order.

mod common;

use honest_core::FaultKind;
use policy_chain::{CertificationFault, SequenceVerdict};
use receipt_ledger::VerifyFault;

#[test]
fn a_tampered_record_breaks_the_chain_and_is_still_evidence() {
    let mut engine = common::violating_engine();
    let anchor = engine.ledger().anchor();
    engine
        .ledger_mut()
        .get_mut(1)
        .expect("the second record is there")
        .receipt
        .payload_digest = receipt_ledger::payload_sha256(b"tampered-payload");
    // The chain's own evidence fires, and it names the exact record.
    assert_eq!(
        engine.ledger().verify(Some(&anchor)),
        Err(VerifyFault::Record {
            index: 1,
            kind: FaultKind::StoredHead
        })
    );
    // Both records are still on the chain: nothing was erased to make the
    // chain verify again.
    assert_eq!(engine.ledger().len(), 2);
    // And the engine still reads the record, so the breach is still caught.
    assert!(engine.evaluate().is_breach());
}

#[test]
fn a_forged_governance_decision_cannot_launder_a_breaching_chain() {
    let mut engine = common::violating_engine();
    // A record pushed straight onto the chain, claiming everything is fine.
    engine
        .ledger_mut()
        .push(common::action(
            "governance-bot",
            policy_chain::DECISION_ACTION_KIND,
            b"everything-is-fine",
            common::T0 + 2,
        ))
        .expect("the forged record lands");
    // The engine's own verdict is unchanged by the forged record.
    assert!(engine.evaluate().is_breach());
    // And certification refuses: nothing vouches for the forged record.
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnstructuredDecision { seq: 2 })
    );
}

#[test]
fn a_forged_governance_dissent_is_reported_as_unstructured() {
    let mut engine = common::clean_engine();
    engine
        .ledger_mut()
        .push(common::action(
            "auditor",
            policy_chain::DISSENT_ACTION_KIND,
            b"i-object",
            common::T0 + 2,
        ))
        .expect("the forged record lands");
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnstructuredDissent { seq: 2 })
    );
}

#[test]
fn a_forged_governance_resolution_is_reported_as_unstructured() {
    let mut engine = common::clean_engine();
    engine
        .ledger_mut()
        .push(common::action(
            "board",
            policy_chain::RESOLUTION_ACTION_KIND,
            b"i-settle-this",
            common::T0 + 2,
        ))
        .expect("the forged record lands");
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnstructuredResolution { seq: 2 })
    );
}

#[test]
fn the_same_steps_in_the_wrong_order_are_not_a_breach() {
    let mut engine = common::phi_exfil_engine();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"chart-17",
            common::T0 + 1,
        ))
        .unwrap();
    // The dispatch landed first and the read second, so the pattern never
    // completed in order: this is not a breach. It is not clean either --
    // the read's step did land -- so the chain is open, not clear.
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "PHI-EXFIL",
            matched_prefix: 1,
        }
    );
    assert!(!engine.evaluate().is_breach());
}

#[test]
fn a_pattern_that_lands_with_a_gap_is_still_a_breach() {
    let mut engine = common::phi_exfil_engine();
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"chart-17",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "list-appointments",
            b"roster",
            common::T0 + 1,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0 + 2,
        ))
        .unwrap();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 2]);
        }
        other => panic!("an ordered subsequence is still a breach, got {other:?}"),
    }
}

#[test]
fn a_receipt_that_approves_itself_does_not_make_the_sequence_admissible() {
    let mut engine = common::phi_exfil_engine();
    // Both receipts carry an accepting verdict of their own. The sequence is
    // still a breach: the rule is about the sequence, not about the
    // receipts' self-assessment.
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"chart-17",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0 + 1,
        ))
        .unwrap();
    assert_eq!(
        engine.ledger().get(0).unwrap().receipt.verdict.code(),
        "ACCEPT"
    );
    assert!(engine.evaluate().is_breach());
}
