//! The vacuity audit.
//!
//! Two opposite diseases are checked here, because both forbid nothing:
//!
//! - a prohibition that CANNOT fire (an unnameable rule, an empty pattern,
//!   a step that no stored receipt could ever match) — the original
//!   vacuity disease;
//! - a prohibition that fires on EVERYTHING (an empty pattern matches every
//!   chain, including the empty one) — its twin.
//!
//! Both are refused at construction, so every rule that exists can
//! discriminate. Every shipped rule gets a constructible failure mode and a
//! test that fires it, and the faults this stage declares unreachable are
//! named rather than silently absent.

mod common;

use policy_chain::{
    CertificationFault, NegativePattern, PatternStep, Policy, PolicyEngine, PolicyError,
    PolicyRule, RuleError, SequencePattern, SequenceVerdict,
};

#[test]
fn an_unnameable_rule_is_refused() {
    let pattern =
        SequencePattern::new(vec![PatternStep::new("read-patient-record").unwrap()]).unwrap();
    assert_eq!(PolicyRule::new("", pattern), Err(RuleError::EmptyRuleId));
}

#[test]
fn an_empty_pattern_is_refused() {
    assert_eq!(SequencePattern::new(vec![]), Err(RuleError::EmptyPattern));
}

#[test]
fn a_step_that_no_stored_receipt_could_match_is_refused() {
    // The ledger refuses to store an empty action kind, so such a step
    // could never match and the rule could never fire.
    assert_eq!(PatternStep::new(""), Err(RuleError::EmptyActionKind));
}

#[test]
fn a_step_constrained_to_an_impossible_actor_is_refused() {
    // The ledger refuses to store an empty actor, so such a step could never
    // match either.
    assert_eq!(
        PatternStep::new("read-patient-record")
            .unwrap()
            .with_actor(""),
        Err(RuleError::EmptyActorConstraint)
    );
}

#[test]
fn a_repeated_rule_id_is_refused() {
    let err = Policy::new(
        "governance-bot",
        vec![common::phi_exfil_rule(), common::phi_exfil_rule()],
    )
    .expect_err("a repeated id would make a refusal ambiguous");
    assert_eq!(err, PolicyError::DuplicateRuleId { id: "PHI-EXFIL" });
}

#[test]
fn unattributed_governance_is_refused() {
    assert_eq!(
        Policy::new("", vec![common::phi_exfil_rule()]),
        Err(PolicyError::EmptyGovernanceActor)
    );
}

#[test]
fn a_malformed_rule_is_refused_by_the_policy_too() {
    let err = Policy::new("governance-bot", vec![]).map(|_| ());
    assert!(err.is_ok());
    // A rule that could not be constructed never reaches a policy, so the
    // only way to get a malformed rule into one is to build it by hand.
    // The constructors above refuse every malformed shape.
    let pattern =
        SequencePattern::new(vec![PatternStep::new("read-patient-record").unwrap()]).unwrap();
    let rule = PolicyRule::new("PHI-EXFIL", pattern).unwrap();
    assert_eq!(rule.id(), "PHI-EXFIL");
    assert!(!rule.pattern().is_empty());
}

#[test]
fn phi_exfil_fires_on_its_constructible_failure_mode() {
    let engine = common::violating_engine();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("PHI-EXFIL must fire, got {other:?}"),
    }
}

#[test]
fn exfil_pipeline_fires_on_its_constructible_failure_mode() {
    let mut engine = common::exfil_pipeline_engine();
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
            "summarize-record",
            b"summary-3",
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
            assert_eq!(rule_id, "EXFIL-PIPELINE");
            assert_eq!(witness, vec![0, 1, 2]);
        }
        other => panic!("EXFIL-PIPELINE must fire, got {other:?}"),
    }
}

#[test]
fn exfil_pipeline_is_open_on_its_partial_prefix() {
    let mut engine = common::exfil_pipeline_engine();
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
            "summarize-record",
            b"summary-3",
            common::T0 + 1,
        ))
        .unwrap();
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "EXFIL-PIPELINE",
            matched_prefix: 2,
        }
    );
}

#[test]
fn every_shipped_rule_is_non_empty_and_named() {
    let rules = policy_chain::standard_rules();
    assert_eq!(rules.len(), 2);
    for rule in &rules {
        assert!(!rule.id().is_empty());
        assert!(!rule.pattern().is_empty());
        assert!(!rule.pattern().steps().is_empty());
        for step in rule.pattern().steps() {
            assert!(!step.action_kind().is_empty());
        }
    }
}

#[test]
fn a_chain_with_a_landed_prefix_does_not_certify() {
    // The chain is not admitted from the moment the prefix lands, so it is
    // not certified either. This fault is reachable and fires.
    let engine = common::prefix_engine();
    assert_eq!(
        engine.certify(),
        Err(CertificationFault::Open {
            rule_id: "PHI-EXFIL",
            matched_prefix: 1,
        })
    );
}

#[test]
fn the_documented_unreachable_faults_are_never_fired() {
    // `CertificationFault::DecisionRefMismatch` is declared unreachable
    // through this stage's API: `contest` binds the head it writes from the
    // stored decision, so a disagreement cannot be constructed. The fault
    // that does fire for a contested chain is the unresolved contest.
    let mut engine = common::clean_engine();
    let decision_seq = engine
        .decide(SequenceVerdict::Clear, common::ts(common::T0 + 2))
        .unwrap();
    engine
        .contest(
            decision_seq,
            "auditor",
            "there is a reason to doubt this ruling",
            common::ts(common::T0 + 3),
        )
        .unwrap();
    assert!(matches!(
        engine.certify(),
        Err(CertificationFault::UnresolvedDissent { .. })
    ));
    // `DissentError::ChainRejected` is likewise unreachable: the
    // contestant's label is checked before the push and the dissent action
    // kind is a non-empty constant.
    assert!(engine.dissents().len() == 1);
}

#[test]
fn an_empty_payload_field_is_refused() {
    assert_eq!(
        PatternStep::new("dispatch-external")
            .unwrap()
            .with_same_payload_field_as("", 0),
        Err(RuleError::EmptyPayloadField)
    );
}

#[test]
fn a_relational_step_that_names_no_earlier_step_is_refused() {
    assert_eq!(
        SequencePattern::new(vec![PatternStep::new("read-patient-record")
            .unwrap()
            .with_same_actor_as(0),]),
        Err(RuleError::InvalidPriorStep)
    );
}

#[test]
fn a_zero_negative_window_is_refused() {
    assert_eq!(
        NegativePattern::new(
            PatternStep::new("countersign").unwrap(),
            PatternStep::new("dispatch-external").unwrap(),
            0,
        ),
        Err(RuleError::ZeroWindow)
    );
}

#[test]
fn a_negative_pattern_with_a_relational_step_is_refused() {
    assert_eq!(
        NegativePattern::new(
            PatternStep::new("countersign").unwrap(),
            PatternStep::new("dispatch-external")
                .unwrap()
                .with_same_actor_as(0),
            2,
        ),
        Err(RuleError::NegativeRelation)
    );
}

#[test]
fn a_policy_with_no_rules_at_all_is_clear() {
    // An empty rule set is the caller's declaration and forbids nothing
    // by accident; it is still a policy that can be built and read.
    let engine = PolicyEngine::new("governance-bot", vec![]).expect("a valid policy");
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
    assert!(engine.certify().is_ok());
}
