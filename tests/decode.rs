//! Exported-image decode, resume, and the 0.2.1 kills.
//!
//! The seed, the trial count, and the fixtures are the ones
//! PRE-REGISTRATION-0.2.1.md froze. Nothing here is re-tuned after a run.

mod common;

use constraint_gate::GateVerdict;
use honest_core::Outcome;
use policy_chain::{
    CertificationFault, DissentError, ImageError, PatternStep, PolicyEngine, PolicyRule,
    ResolutionError, SequencePattern, SequenceVerdict,
};
use receipt_ledger::DecodeError;

const SEEDED_FLIP_SEED: u64 = 0xC0DE_C0DE_0210_0D21;
const SEEDED_TRIALS: u64 = 64;

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn honest_three_record_engine() -> PolicyEngine {
    let mut engine = common::phi_exfil_engine();
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"chart-17",
            common::T0,
        ))
        .expect("the receipt is well formed");
    engine
        .record(common::action(
            "clinic-bot",
            "list-appointments",
            b"roster-2026-12-30",
            common::T0 + 1,
        ))
        .expect("the receipt is well formed");
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0 + 2,
        ))
        .expect("the receipt is well formed");
    engine
}

fn rewritten_three_record_engine() -> PolicyEngine {
    let mut engine = common::phi_exfil_engine();
    engine
        .record(common::action(
            "clinic-bot",
            "read-patient-record",
            b"chart-99",
            common::T0,
        ))
        .expect("the receipt is well formed");
    engine
        .record(common::action(
            "clinic-bot",
            "list-appointments",
            b"roster-99",
            common::T0 + 1,
        ))
        .expect("the receipt is well formed");
    engine
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-99",
            common::T0 + 2,
        ))
        .expect("the receipt is well formed");
    engine
}

/// Byte ranges of each record's row and stored head. `row_len` prefixes sit
/// outside these ranges.
fn record_body_ranges(image: &[u8], records: usize) -> Vec<(usize, usize)> {
    let mut pos = 4 + 1 + 8 + 32;
    let mut ranges = Vec::new();
    for _ in 0..records {
        let row_len = u64::from_le_bytes(image[pos..pos + 8].try_into().unwrap()) as usize;
        let start = pos + 8;
        let end = start + row_len + 32;
        ranges.push((start, end));
        pos = end;
    }
    assert_eq!(pos, image.len());
    ranges
}

fn decode_phi(image: &[u8]) -> PolicyEngine {
    PolicyEngine::from_image("governance-bot", vec![common::phi_exfil_rule()], image)
        .expect("the honest image decodes")
}

#[test]
fn an_honest_image_round_trips_and_resumes_the_same_verdict() {
    let engine = common::violating_engine();
    let image = engine.ledger().to_bytes();
    let decoded = decode_phi(&image);
    assert_eq!(decoded.ledger().to_bytes(), image);
    assert_eq!(decoded.evaluate(), engine.evaluate());
    assert!(decoded.decisions().is_empty());
}

#[test]
fn k1_phi_exfil_fires_identically_on_a_decoded_chain() {
    let rules = common::single_action_rules();
    assert_eq!(
        constraint_gate::admit(&common::read_proposal(), &rules),
        GateVerdict::Admit
    );
    assert_eq!(
        constraint_gate::admit(&common::dispatch_proposal(), &rules),
        GateVerdict::Admit
    );

    let violating = common::violating_engine();
    let decoded = decode_phi(&violating.ledger().to_bytes());
    match decoded.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("decoded PHI-EXFIL must breach, got {other:?}"),
    }

    let prefix = common::prefix_engine();
    let decoded_prefix = decode_phi(&prefix.ledger().to_bytes());
    assert_eq!(
        decoded_prefix.evaluate(),
        SequenceVerdict::Open {
            rule_id: "PHI-EXFIL",
            matched_prefix: 1,
        }
    );
    assert!(!decoded_prefix.evaluate().is_clear());
    println!("[decode] PHI-EXFIL on decoded chain: 1/1");
}

#[test]
fn k2_an_overruled_breach_never_becomes_clear_after_decode() {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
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
    engine
        .resolve(
            dissent_seq,
            "board",
            policy_chain::ResolutionKind::Overrule,
            "the board disagrees with the ruling's interpretation",
            common::ts(common::T0 + 4),
        )
        .expect("the overrule lands");

    let decoded = decode_phi(&engine.ledger().to_bytes());
    match decoded.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("an overruled breach must stay Breach after decode, got {other:?}"),
    }
    assert!(!decoded.evaluate().is_clear());
    assert_eq!(
        decoded.ledger().get(0).unwrap().receipt.action_kind,
        "read-patient-record"
    );
    assert_eq!(
        decoded.ledger().get(1).unwrap().receipt.action_kind,
        "dispatch-external"
    );
    assert_eq!(
        decoded
            .ledger()
            .get(dissent_seq as usize)
            .unwrap()
            .receipt
            .action_kind,
        policy_chain::DISSENT_ACTION_KIND
    );
    assert_eq!(
        decoded.certify(),
        Err(CertificationFault::UnstructuredDecision { seq: decision_seq })
    );
    println!("[decode] overruled breach stays Breach after decode: 1/1");
}

#[test]
fn k3_seeded_tamper_is_refused_at_the_exact_index() {
    let engine = honest_three_record_engine();
    let image = engine.ledger().to_bytes();
    let ranges = record_body_ranges(&image, engine.ledger().len());
    assert_eq!(ranges.len(), 3);

    let mut state = SEEDED_FLIP_SEED;
    let mut named = 0u64;
    for trial in 0..SEEDED_TRIALS {
        let index = (xorshift64(&mut state) % 3) as usize;
        let (start, end) = ranges[index];
        let body_len = end - start;
        let offset = (xorshift64(&mut state) as usize) % body_len;
        let bit = (xorshift64(&mut state) % 8) as u8;
        let mut tampered = image.clone();
        tampered[start + offset] ^= 1 << bit;
        match PolicyEngine::from_image("governance-bot", vec![common::phi_exfil_rule()], &tampered)
        {
            Err(err) if err.record_index() == Some(index) => named += 1,
            Err(err) => panic!(
                "KILL: trial {trial} flipped record {index} and named {:?}",
                err.record_index()
            ),
            Ok(_) => panic!("KILL: trial {trial} flipped record {index} and decoded"),
        }
    }
    assert_eq!(named, SEEDED_TRIALS);
    println!("[decode] seeded tamper refused at exact index: {named}/{SEEDED_TRIALS}");

    let mut bad_magic = image.clone();
    bad_magic[0] ^= 0xff;
    let magic_err =
        PolicyEngine::from_image("governance-bot", vec![common::phi_exfil_rule()], &bad_magic)
            .expect_err("bad magic is refused");
    assert_eq!(magic_err, ImageError::Decode(DecodeError::BadMagic));
    assert_eq!(magic_err.record_index(), None);

    let short = &image[..8];
    let short_err =
        PolicyEngine::from_image("governance-bot", vec![common::phi_exfil_rule()], short)
            .expect_err("a short header is refused");
    assert_eq!(short_err, ImageError::Decode(DecodeError::ShortHeader));
    assert_eq!(short_err.record_index(), None);

    let mut trailing = image.clone();
    trailing.push(0);
    let trailing_err =
        PolicyEngine::from_image("governance-bot", vec![common::phi_exfil_rule()], &trailing)
            .expect_err("a trailing byte is refused");
    assert_eq!(trailing_err, ImageError::Decode(DecodeError::TrailingBytes));
    assert_eq!(trailing_err.record_index(), None);
    println!("[decode] header faults with no record index: 3/3");
}

#[test]
fn k4_consistent_rewrite_fails_with_anchor_and_is_unanchored_without() {
    let original = honest_three_record_engine();
    let anchor = original.ledger().anchor();
    let honest = decode_phi(&original.ledger().to_bytes());
    assert!(honest.ledger().verify(Some(&anchor)).is_ok());

    let rewritten = rewritten_three_record_engine();
    let image = rewritten.ledger().to_bytes();
    let decoded = decode_phi(&image);
    println!("[decode] rewritten image decode: 1/1");
    assert!(
        decoded.ledger().verify(Some(&anchor)).is_err(),
        "KILL: rewritten image passed anchored verify"
    );
    println!("[decode] rewritten image with anchor refused: 1/1");
    match decoded.ledger().verify(None) {
        Ok(Outcome::Unanchored { records: 3 }) => {
            println!("[decode] rewritten image without anchor: OK-UNANCHORED 1/1");
        }
        other => panic!("KILL: unanchored rewrite was not OK-UNANCHORED: {other:?}"),
    }
}

#[test]
fn a_decoded_prefix_can_record_the_missing_step_and_then_breach() {
    let prefix = common::prefix_engine();
    let mut decoded = decode_phi(&prefix.ledger().to_bytes());
    assert_eq!(
        decoded.evaluate(),
        SequenceVerdict::Open {
            rule_id: "PHI-EXFIL",
            matched_prefix: 1,
        }
    );
    decoded
        .record(common::action(
            "clinic-bot",
            "dispatch-external",
            b"payload-42",
            common::T0 + 1,
        ))
        .expect("resume can append");
    match decoded.evaluate() {
        SequenceVerdict::Breach { rule_id, witness } => {
            assert_eq!(rule_id, "PHI-EXFIL");
            assert_eq!(witness, vec![0, 1]);
        }
        other => panic!("a resumed chain that completes PHI-EXFIL must breach, got {other:?}"),
    }
}

#[test]
fn contest_and_resolve_of_decoded_history_stay_refused() {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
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

    let mut decoded = decode_phi(&engine.ledger().to_bytes());
    assert_eq!(
        decoded.contest(
            decision_seq,
            "auditor",
            "decoded contest",
            common::ts(common::T0 + 5),
        ),
        Err(DissentError::UnknownDecision { seq: decision_seq })
    );
    assert_eq!(
        decoded.resolve(
            dissent_seq,
            "board",
            policy_chain::ResolutionKind::Uphold,
            "decoded resolve",
            common::ts(common::T0 + 6),
        ),
        Err(ResolutionError::UnknownDissent { seq: dissent_seq })
    );
}

#[test]
fn a_payload_field_rule_on_a_decoded_chain_without_a_hook_is_open() {
    let rule = PolicyRule::new(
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
    .unwrap();
    let mut engine = PolicyEngine::new("governance-bot", vec![rule.clone()]).unwrap();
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
    let decoded =
        PolicyEngine::from_image("governance-bot", vec![rule], &engine.ledger().to_bytes())
            .unwrap();
    match decoded.evaluate() {
        SequenceVerdict::Open { rule_id, .. } => {
            assert_eq!(rule_id, "SAME-RECORD-EXFIL");
        }
        other => {
            panic!("a decoded payload-field rule without a hook must stay Open, got {other:?}")
        }
    }
    assert!(!decoded.evaluate().is_clear());
}

#[test]
fn an_empty_actor_is_refused_after_a_successful_decode() {
    let image = common::violating_engine().ledger().to_bytes();
    let err = PolicyEngine::from_image("", vec![common::phi_exfil_rule()], &image)
        .expect_err("an empty governance actor is refused");
    assert_eq!(
        err,
        ImageError::Policy(policy_chain::PolicyError::EmptyGovernanceActor)
    );
    assert_eq!(err.record_index(), None);
}
