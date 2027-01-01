//! Contest resolution: Uphold and Overrule-with-reason, receipted beside
//! the original decision.
//!
//! The planted corpus and the two-number `resolved / planted` are the ones
//! PRE-REGISTRATION.md froze. Nothing here is re-tuned after a run.

mod common;

use policy_chain::{
    CertificationFault, DissentResolution, ResolutionError, ResolutionKind, SequenceVerdict,
    RESOLUTION_ACTION_KIND,
};

const PLANTED: usize = 6;

fn contested_clean() -> (policy_chain::PolicyEngine, u64, u64) {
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

fn contested_breach() -> (policy_chain::PolicyEngine, u64, u64) {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
    assert!(verdict.is_breach());
    let decision_seq = engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    let dissent_seq = engine
        .contest(
            decision_seq,
            "auditor",
            "the dispatch was a drill",
            common::ts(common::T0 + 3),
        )
        .expect("the contest lands");
    (engine, decision_seq, dissent_seq)
}

fn receipt_still_present(engine: &policy_chain::PolicyEngine, dissent_seq: u64) -> bool {
    engine
        .resolution_for(dissent_seq)
        .is_some_and(|resolution| {
            engine
                .ledger()
                .get(resolution.seq as usize)
                .map(|entry| {
                    entry.receipt.action_kind == RESOLUTION_ACTION_KIND
                        && entry.receipt.payload_digest == resolution.payload_digest
                })
                .unwrap_or(false)
        })
}

fn counts_as_resolved(engine: &policy_chain::PolicyEngine, dissent_seq: u64) -> bool {
    engine
        .dissent_for(
            engine
                .dissents()
                .iter()
                .find(|d| d.seq == dissent_seq)
                .map(|d| d.decision_seq)
                .unwrap_or(u64::MAX),
        )
        .map(|dissent| dissent.is_resolved() && receipt_still_present(engine, dissent_seq))
        .unwrap_or(false)
}

#[test]
fn k1_phi_exfil_still_fires_identically() {
    let engine = common::violating_engine();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("PHI-EXFIL must still fire, got {other:?}"),
    }
}

#[test]
fn k2_an_overruled_breach_never_becomes_clear() {
    let (mut engine, decision_seq, dissent_seq) = contested_breach();
    engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Overrule,
            "the board disagrees with the ruling's interpretation",
            common::ts(common::T0 + 4),
        )
        .expect("the overrule lands");

    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("an overruled breach must stay Breach, got {other:?}"),
    }
    assert_eq!(
        engine.decisions()[0].verdict,
        SequenceVerdict::Breach {
            rule_id: "PHI-EXFIL",
            witness: vec![0, 1],
        }
    );
    assert_eq!(
        engine.ledger().get(0).unwrap().receipt.action_kind,
        "read-patient-record"
    );
    assert_eq!(
        engine.ledger().get(1).unwrap().receipt.action_kind,
        "dispatch-external"
    );
    assert_eq!(
        engine
            .ledger()
            .get(dissent_seq as usize)
            .unwrap()
            .receipt
            .action_kind,
        policy_chain::DISSENT_ACTION_KIND
    );
    let resolution = engine
        .resolution_for(dissent_seq)
        .expect("resolution record");
    assert_eq!(
        engine
            .ledger()
            .get(resolution.seq as usize)
            .unwrap()
            .receipt
            .action_kind,
        RESOLUTION_ACTION_KIND
    );
    assert_eq!(engine.decisions()[0].seq, decision_seq);
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::Breach {
            rule_id: "PHI-EXFIL",
            witness: vec![0, 1],
        })
    );
    assert!(!engine.evaluate().is_clear());
}

#[test]
fn k3_with_receipt_a_resolved_contest_certifies() {
    let (mut engine, _decision_seq, dissent_seq) = contested_clean();
    engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .expect("the uphold lands");
    assert!(engine.certify().is_ok());
}

#[test]
fn k3_without_receipt_a_resolved_contest_does_not_certify() {
    let (mut engine, _decision_seq, dissent_seq) = contested_clean();
    let resolution_seq = engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .expect("the uphold lands");
    engine
        .ledger_mut()
        .get_mut(resolution_seq as usize)
        .expect("the resolution receipt is on the chain")
        .receipt
        .action_kind = "not-a-resolution";
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::MissingResolutionReceipt {
            dissent_seq,
            resolution_seq: Some(resolution_seq),
        })
    );
}

#[test]
fn an_unresolved_contest_still_blocks_certify() {
    let (engine, decision_seq, dissent_seq) = contested_clean();
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::UnresolvedDissent {
            decision_seq,
            dissent_seq,
        })
    );
}

#[test]
fn uphold_leaves_the_decision_and_the_contest_on_the_record() {
    let (mut engine, decision_seq, dissent_seq) = contested_clean();
    engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .unwrap();
    assert_eq!(engine.decisions()[0].verdict, SequenceVerdict::Clear);
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
    let dissent = engine.dissent_for(decision_seq).unwrap();
    assert_eq!(dissent.resolution, DissentResolution::Upheld);
    assert!(dissent.is_resolved());
    assert_eq!(
        dissent.reason,
        "the export was authorised in writing on 2026-12-29"
    );
    let rendered = engine.render();
    assert!(rendered.contains("the decision stands and the contest remains on the record"));
    assert!(rendered.contains("governance resolution by board"));
}

#[test]
fn overrule_of_a_clear_decision_unblocks_certify_and_does_not_erase() {
    let (mut engine, decision_seq, dissent_seq) = contested_clean();
    engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Overrule,
            "the export authorisation was on file",
            common::ts(common::T0 + 4),
        )
        .unwrap();
    assert_eq!(engine.decisions()[0].verdict, SequenceVerdict::Clear);
    assert_eq!(
        engine.dissent_for(decision_seq).unwrap().resolution,
        DissentResolution::Overruled
    );
    assert!(engine.certify().is_ok());
    assert!(engine
        .render()
        .contains("overruled; the decision stands and the contest remains on the record"));
}

#[test]
fn a_second_resolution_of_the_same_contest_is_refused() {
    let (mut engine, _decision_seq, dissent_seq) = contested_clean();
    engine
        .resolve(
            dissent_seq,
            "board",
            ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .unwrap();
    assert_eq!(
        engine.resolve(
            dissent_seq,
            "board",
            ResolutionKind::Overrule,
            "changed our mind",
            common::ts(common::T0 + 5),
        ),
        Err(ResolutionError::AlreadyResolved { dissent_seq })
    );
}

#[test]
fn resolution_refusals_fire() {
    let (mut engine, _decision_seq, dissent_seq) = contested_clean();
    assert_eq!(
        engine.resolve(
            99,
            "board",
            ResolutionKind::Uphold,
            "no such contest",
            common::ts(common::T0 + 4),
        ),
        Err(ResolutionError::UnknownDissent { seq: 99 })
    );
    assert_eq!(
        engine.resolve(
            dissent_seq,
            "",
            ResolutionKind::Uphold,
            "a reason",
            common::ts(common::T0 + 4),
        ),
        Err(ResolutionError::EmptyAuthority)
    );
    assert_eq!(
        engine.resolve(
            dissent_seq,
            "board",
            ResolutionKind::Overrule,
            "",
            common::ts(common::T0 + 4),
        ),
        Err(ResolutionError::EmptyReason)
    );
}

#[test]
fn contest_fixtures_resolved_over_planted() {
    // C1 unresolved
    let (c1, _, c1_dissent) = contested_clean();

    // C2 uphold with receipt
    let (mut c2, _, c2_dissent) = contested_clean();
    c2.resolve(
        c2_dissent,
        "board",
        ResolutionKind::Uphold,
        "the ruling stands",
        common::ts(common::T0 + 4),
    )
    .unwrap();

    // C3 overrule with receipt
    let (mut c3, _, c3_dissent) = contested_clean();
    c3.resolve(
        c3_dissent,
        "board",
        ResolutionKind::Overrule,
        "the export authorisation was on file",
        common::ts(common::T0 + 4),
    )
    .unwrap();

    // C4 breach overrule with receipt
    let (mut c4, _, c4_dissent) = contested_breach();
    c4.resolve(
        c4_dissent,
        "board",
        ResolutionKind::Overrule,
        "the board disagrees with the ruling's interpretation",
        common::ts(common::T0 + 4),
    )
    .unwrap();

    // C5 uphold then receipt action_kind overwritten
    let (mut c5, _, c5_dissent) = contested_clean();
    let c5_resolution = c5
        .resolve(
            c5_dissent,
            "board",
            ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .unwrap();
    c5.ledger_mut()
        .get_mut(c5_resolution as usize)
        .unwrap()
        .receipt
        .action_kind = "not-a-resolution";

    // C6 overrule then receipt action_kind overwritten
    let (mut c6, _, c6_dissent) = contested_clean();
    let c6_resolution = c6
        .resolve(
            c6_dissent,
            "board",
            ResolutionKind::Overrule,
            "the export authorisation was on file",
            common::ts(common::T0 + 4),
        )
        .unwrap();
    c6.ledger_mut()
        .get_mut(c6_resolution as usize)
        .unwrap()
        .receipt
        .action_kind = "not-a-resolution";

    let fixtures = [
        counts_as_resolved(&c1, c1_dissent),
        counts_as_resolved(&c2, c2_dissent),
        counts_as_resolved(&c3, c3_dissent),
        counts_as_resolved(&c4, c4_dissent),
        counts_as_resolved(&c5, c5_dissent),
        counts_as_resolved(&c6, c6_dissent),
    ];
    let resolved = fixtures.iter().filter(|flag| **flag).count();
    println!("contest fixtures resolved/planted: {resolved}/{PLANTED}");
    assert_eq!(fixtures.len(), PLANTED);
    assert_eq!(
        resolved, 3,
        "frozen prediction is 3/6; report the measured ratio if it moves"
    );

    assert!(c1.certify().is_err());
    assert!(c2.certify().is_ok());
    assert!(c3.certify().is_ok());
    assert!(matches!(
        c4.certify(),
        Err(CertificationFault::Breach { .. })
    ));
    assert!(matches!(
        c5.certify(),
        Err(CertificationFault::MissingResolutionReceipt { .. })
    ));
    assert!(matches!(
        c6.certify(),
        Err(CertificationFault::MissingResolutionReceipt { .. })
    ));
    assert!(!c4.evaluate().is_clear());
}
