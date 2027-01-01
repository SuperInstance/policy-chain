//! Relational steps and the caller-supplied payload-decoder hook.
//!
//! Existing actor-free PHI-EXFIL matching is unchanged: a confederate pair
//! still breaches. A same-actor rule does not.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use policy_chain::{PatternStep, PolicyEngine, PolicyRule, SequencePattern, SequenceVerdict};
use receipt_ledger::payload_sha256;

fn same_actor_rule() -> PolicyRule {
    PolicyRule::new(
        "PHI-EXFIL-SAME-ACTOR",
        SequencePattern::new(vec![
            PatternStep::new("read-patient-record").unwrap(),
            PatternStep::new("dispatch-external")
                .unwrap()
                .with_same_actor_as(0),
        ])
        .unwrap(),
    )
    .unwrap()
}

fn payload_field_rule() -> PolicyRule {
    PolicyRule::new(
        "SAME-RECORD-EXFIL",
        SequencePattern::new(vec![
            PatternStep::new("read-patient-record").unwrap(),
            PatternStep::new("dispatch-external")
                .unwrap()
                .with_same_payload_field_as("record-id", 0)
                .unwrap(),
        ])
        .unwrap(),
    )
    .unwrap()
}

fn field_reader(bytes: &[u8], field: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.split('\n') {
        if let Some((name, value)) = line.split_once('=') {
            if name == field {
                return Some(value.as_bytes().to_vec());
            }
        }
    }
    None
}

#[test]
fn phi_exfil_still_catches_the_confederate_pair() {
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
            "auditor",
            "dispatch-external",
            b"payload-42",
            common::T0 + 1,
        ))
        .unwrap();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => {
            panic!("actor-free PHI-EXFIL must still catch the confederate pair, got {other:?}")
        }
    }
}

#[test]
fn a_same_actor_rule_does_not_fire_on_the_confederate_pair() {
    let mut engine = PolicyEngine::new("governance-bot", vec![same_actor_rule()]).unwrap();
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
            "auditor",
            "dispatch-external",
            b"payload-42",
            common::T0 + 1,
        ))
        .unwrap();
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "PHI-EXFIL-SAME-ACTOR",
            matched_prefix: 1,
        }
    );
    assert!(!engine.evaluate().is_breach());
}

#[test]
fn a_same_actor_rule_fires_when_the_same_actor_completes_the_pair() {
    let mut engine = PolicyEngine::new("governance-bot", vec![same_actor_rule()]).unwrap();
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
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL-SAME-ACTOR");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("same-actor pair must breach, got {other:?}"),
    }
}

#[test]
fn a_payload_field_rule_without_a_decoder_is_open_never_clear() {
    let mut engine = PolicyEngine::new("governance-bot", vec![payload_field_rule()]).unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"record-id=chart-17",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"record-id=chart-17",
            common::T0 + 1,
        ))
        .unwrap();
    match engine.evaluate() {
        SequenceVerdict::Open { rule_id, .. } => {
            assert_eq!(rule_id, "SAME-RECORD-EXFIL");
        }
        other => {
            panic!("missing decoder must be Open, never Clear or a silent Breach, got {other:?}")
        }
    }
    assert!(!engine.evaluate().is_clear());
}

#[test]
fn a_payload_field_rule_with_a_decoder_fires_when_the_fields_match() {
    let read = b"record-id=chart-17".to_vec();
    let dispatch = b"record-id=chart-17".to_vec();
    let store = Arc::new(Mutex::new(BTreeMap::from([
        (payload_sha256(&read), read),
        (payload_sha256(&dispatch), dispatch),
    ])));
    let mut engine = PolicyEngine::new("governance-bot", vec![payload_field_rule()]).unwrap();
    let decoder_store = Arc::clone(&store);
    engine.set_payload_decoder(move |digest| decoder_store.lock().unwrap().get(digest).cloned());
    engine.set_payload_field_reader(field_reader);
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"record-id=chart-17",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"record-id=chart-17",
            common::T0 + 1,
        ))
        .unwrap();
    match engine.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "SAME-RECORD-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("matching payload fields must breach, got {other:?}"),
    }
}

#[test]
fn a_payload_field_rule_with_a_decoder_does_not_fire_when_the_fields_differ() {
    let read = b"record-id=chart-17".to_vec();
    let dispatch = b"record-id=chart-99".to_vec();
    let store = Arc::new(Mutex::new(BTreeMap::from([
        (payload_sha256(&read), read),
        (payload_sha256(&dispatch), dispatch),
    ])));
    let mut engine = PolicyEngine::new("governance-bot", vec![payload_field_rule()]).unwrap();
    let decoder_store = Arc::clone(&store);
    engine.set_payload_decoder(move |digest| decoder_store.lock().unwrap().get(digest).cloned());
    engine.set_payload_field_reader(field_reader);
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"record-id=chart-17",
            common::T0,
        ))
        .unwrap();
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"record-id=chart-99",
            common::T0 + 1,
        ))
        .unwrap();
    assert!(!engine.evaluate().is_breach());
    assert_eq!(
        engine.evaluate(),
        SequenceVerdict::Open {
            rule_id: "SAME-RECORD-EXFIL",
            matched_prefix: 1,
        }
    );
}
