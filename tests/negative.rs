//! Negative patterns: X must NOT follow Y within k steps.

mod common;

use policy_chain::{NegativePattern, PatternStep, PolicyEngine, PolicyRule, SequenceVerdict};

fn no_dispatch_after_countersign() -> PolicyRule {
    PolicyRule::negative(
        "NO-DISPATCH-AFTER-COUNTERSIGN",
        NegativePattern::new(
            PatternStep::new("countersign").unwrap(),
            PatternStep::new("dispatch-external").unwrap(),
            2,
        )
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn dispatch_inside_the_window_is_a_breach() {
    let mut engine =
        PolicyEngine::new("governance-bot", vec![no_dispatch_after_countersign()]).unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "countersign",
            b"ok",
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
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "NO-DISPATCH-AFTER-COUNTERSIGN");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("dispatch inside the window must breach, got {other:?}"),
    }
}

#[test]
fn dispatch_after_the_window_is_not_a_breach() {
    let mut engine =
        PolicyEngine::new("governance-bot", vec![no_dispatch_after_countersign()]).unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "countersign",
            b"ok",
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
            "send-reminder",
            b"reminder",
            common::T0 + 2,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0 + 3,
        ))
        .unwrap();
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
}

#[test]
fn an_open_window_is_open_never_clear() {
    let mut engine =
        PolicyEngine::new("governance-bot", vec![no_dispatch_after_countersign()]).unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "countersign",
            b"ok",
            common::T0,
        ))
        .unwrap();
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "NO-DISPATCH-AFTER-COUNTERSIGN",
            matched_prefix: 1,
        }
    );
    assert!(!engine.evaluate().is_clear());
}

#[test]
fn a_chain_that_never_opens_the_window_is_clear() {
    let mut engine =
        PolicyEngine::new("governance-bot", vec![no_dispatch_after_countersign()]).unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0,
        ))
        .unwrap();
    assert_eq!(engine.evaluate(), SequenceVerdict::Clear);
}
