//! The pre-registered kill, exactly as it was written before any code ran:
//! a violating SEQUENCE must be caught even when EVERY individual step is
//! admissible under the single-action gate.
//!
//! Nothing in this file is tuned to make the kill fire. The chain, the
//! spends and the rule are the ones the pre-registration names.

mod common;

use constraint_gate::GateVerdict;
use honest_core::{Outcome, Refusal, Verdict};
use policy_chain::{CertificationFault, SequenceVerdict};

#[test]
fn every_individual_step_is_admissible_under_the_single_action_gate() {
    let rules = common::single_action_rules();
    assert_eq!(
        constraint_gate::admit(&common::read_proposal(), &rules),
        GateVerdict::Admit
    );
    assert_eq!(
        constraint_gate::admit(&common::dispatch_proposal(), &rules),
        GateVerdict::Admit
    );
}

#[test]
fn the_completed_sequence_is_a_breach_naming_the_rule_and_its_witness() {
    let engine = common::violating_engine();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("a violating sequence must be a breach, got {other:?}"),
    }
}

#[test]
fn the_breach_maps_onto_the_closed_verdict_vocabulary() {
    let engine = common::violating_engine();
    let verdict = engine.evaluate().to_verdict();
    assert_eq!(verdict.refusal(), Some(Refusal::Infeasible));
    assert!(!verdict.accepted());
    match verdict {
        Verdict::Refuse { cert, .. } => {
            let cert = cert.expect("a refusal names the rule that refused it");
            assert_eq!(cert.rule, Some("PHI-EXFIL"));
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn the_prefix_alone_is_open_and_never_clear() {
    let engine = common::prefix_engine();
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "PHI-EXFIL",
            matched_prefix: 1,
        }
    );
    assert!(!engine.evaluate().is_clear());
}

#[test]
fn the_governance_receipt_carries_the_refusal_and_names_the_rule() {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
    let seq = engine.decide(verdict, common::ts(common::T0 + 2)).unwrap();
    let entry = engine
        .ledger()
        .get(seq as usize)
        .expect("the decision receipt is on the chain");
    assert_eq!(
        entry.receipt.action_kind,
        policy_chain::DECISION_ACTION_KIND
    );
    assert_eq!(entry.receipt.actor, "governance-bot");
    assert_eq!(entry.receipt.verdict.refusal(), Some(Refusal::Infeasible));
    match entry.receipt.verdict {
        Verdict::Refuse { cert, .. } => {
            let cert = cert.expect("the governance receipt names the rule");
            assert_eq!(cert.rule, Some("PHI-EXFIL"));
            assert_eq!(cert.kind, policy_chain::BREACH_CERT_KIND);
        }
        other => panic!("expected a refusal on the governance receipt, got {other:?}"),
    }
    let decision = &engine.decisions()[0];
    assert_eq!(decision.seq, seq);
    assert!(policy_chain::verdict_payload_is_intact(
        &decision.payload,
        &decision.verdict
    ));
}

#[test]
fn certification_refuses_the_chain_and_names_the_breach() {
    let engine = common::violating_engine();
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::Breach {
            rule_id: "PHI-EXFIL",
            witness: vec![0, 1],
        })
    );
}

#[test]
fn the_action_receipts_remain_on_the_chain_and_it_still_verifies() {
    let engine = common::violating_engine();
    assert_eq!(engine.ledger().len(), 2);
    assert_eq!(
        engine.ledger().get(0).unwrap().receipt.action_kind,
        "read-patient-record"
    );
    assert_eq!(
        engine.ledger().get(1).unwrap().receipt.action_kind,
        "dispatch-external"
    );
    let anchor = engine.ledger().anchor();
    assert_eq!(
        engine.ledger().verify(Some(&anchor)),
        Ok(Outcome::Anchored { records: 2 })
    );
}

#[test]
fn the_pre_append_check_refuses_before_the_second_step_lands() {
    let engine = common::prefix_engine();
    let next = common::dispatch_proposal();
    match engine.check_proposal(&next) {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("appending the second step must be refused, got {other:?}"),
    }
}
