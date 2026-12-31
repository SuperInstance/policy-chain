//! Dissent preservation: a contest is permission to disagree, and the
//! disagreeing position stays on the record.
//!
//! The overruled position is never erased. The decision receipt, the dissent
//! receipt and the rendering all name it, the engine's verdict is unchanged
//! by the contest, and certification refuses while the contest stands.

mod common;

use policy_chain::{CertificationFault, DissentError, DissentResolution, SequenceVerdict};

/// A clean chain with one governance decision and one contest of it.
fn contested() -> (policy_chain::PolicyEngine, u64, u64) {
    let mut engine = common::clean_engine();
    let verdict = engine.evaluate();
    assert_eq!(verdict, SequenceVerdict::Clear);
    let decision_seq = engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    let dissent_seq = engine
        .contest(
            decision_seq,
            "auditor",
            "the export was authorised in writing on 2026-12-29",
            common::ts(common::T0 + 3),
        )
        .expect("the contest lands");
    (engine, decision_seq, dissent_seq)
}

#[test]
fn a_contest_does_not_change_the_decision() {
    let (engine, decision_seq, _dissent_seq) = contested();
    assert_eq!(engine.decisions()[0].seq, decision_seq);
    assert_eq!(engine.decisions()[0].verdict, SequenceVerdict::Clear);
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
}

#[test]
fn the_overruled_position_stays_readable_in_the_engines_records() {
    let (engine, decision_seq, dissent_seq) = contested();
    let dissent = engine
        .dissent_for(decision_seq)
        .expect("the contest is on the record");
    assert_eq!(dissent.seq, dissent_seq);
    assert_eq!(dissent.decision_seq, decision_seq);
    assert_eq!(dissent.contestant, "auditor");
    assert_eq!(
        dissent.reason,
        "the export was authorised in writing on 2026-12-29"
    );
    assert_eq!(dissent.resolution, DissentResolution::Unresolved);
    assert!(!dissent.is_resolved());
    assert!(policy_chain::dissent_payload_is_intact(
        &dissent.payload,
        dissent.decision_seq,
        &dissent.decision_head,
        &dissent.reason
    ));
}

#[test]
fn the_overruled_position_stays_readable_on_the_chain() {
    let (engine, decision_seq, dissent_seq) = contested();
    let decision = engine
        .ledger()
        .get(decision_seq as usize)
        .expect("the decision receipt is on the chain");
    assert_eq!(
        decision.receipt.action_kind,
        policy_chain::DECISION_ACTION_KIND
    );
    let dissent = engine
        .ledger()
        .get(dissent_seq as usize)
        .expect("the dissent receipt is on the chain");
    assert_eq!(
        dissent.receipt.action_kind,
        policy_chain::DISSENT_ACTION_KIND
    );
    assert_eq!(dissent.receipt.actor, "auditor");
    // A dissent is never an acceptance: the decision's meaning is contested.
    assert_eq!(dissent.receipt.verdict.code(), "INCONCLUSIVE");
    assert!(!dissent.receipt.verdict.accepted());
}

#[test]
fn the_rendering_names_the_contest_and_the_decision_it_contests() {
    let (engine, decision_seq, dissent_seq) = contested();
    let rendered = engine.render();
    assert!(
        rendered.contains(&format!(
            "#{dissent_seq} governance dissent by auditor contesting decision #{decision_seq}"
        )),
        "the rendering must name the contest and the decision it contests: {rendered}"
    );
    assert!(
        rendered.contains("the export was authorised in writing on 2026-12-29"),
        "the rendering must carry the contest's reason: {rendered}"
    );
    assert!(
        rendered.contains("the decision stands and the contest remains on the record"),
        "the rendering must say that the overruled position is preserved: {rendered}"
    );
}

#[test]
fn certification_refuses_while_the_contest_is_unresolved() {
    let (engine, decision_seq, dissent_seq) = contested();
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnresolvedDissent {
            decision_seq,
            dissent_seq,
        })
    );
}

#[test]
fn a_later_decision_does_not_erase_the_overruled_position() {
    let (mut engine, decision_seq, dissent_seq) = contested();
    let later = engine
        .decide(SequenceVerdict::Clear, common::ts(common::T0 + 4))
        .expect("the later decision lands");
    assert!(later > dissent_seq);
    // The contest is still there, still readable, still refusing certification.
    assert_eq!(engine.dissent_for(decision_seq).unwrap().seq, dissent_seq);
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnresolvedDissent {
            decision_seq,
            dissent_seq,
        })
    );
}

#[test]
fn a_contest_of_a_decision_that_does_not_exist_is_refused() {
    let mut engine = common::clean_engine();
    assert_eq!(
        engine.contest(
            7,
            "auditor",
            "there was no decision to contest",
            common::ts(common::T0 + 2)
        ),
        Err(DissentError::UnknownDecision { seq: 7 })
    );
    assert!(engine.dissents().is_empty());
}

#[test]
fn an_unattributed_contest_is_refused() {
    let mut engine = common::clean_engine();
    let decision_seq = engine
        .decide(SequenceVerdict::Clear, common::ts(common::T0 + 2))
        .unwrap();
    assert_eq!(
        engine.contest(decision_seq, "", "a reason", common::ts(common::T0 + 3)),
        Err(DissentError::EmptyContestant)
    );
}

#[test]
fn a_contest_without_a_reason_is_refused() {
    let mut engine = common::clean_engine();
    let decision_seq = engine
        .decide(SequenceVerdict::Clear, common::ts(common::T0 + 2))
        .unwrap();
    assert_eq!(
        engine.contest(decision_seq, "auditor", "", common::ts(common::T0 + 3)),
        Err(DissentError::EmptyReason)
    );
    assert!(engine.dissents().is_empty());
}
