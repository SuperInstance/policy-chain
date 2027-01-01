//! Golden pins.
//!
//! These values were taken from a real run of this crate, not written by
//! hand: the chain roots, the governance payload digests and the rendered
//! trail below are exactly what the engine produced. If any of them moves,
//! something in the chain encoding, the governance payload encoding or the
//! rendering changed — and that is a change somebody has to look at and say
//! out loud, not a silent drift.

mod common;

use receipt_ledger::digest_hex;

/// The genesis digest every chain in this suite starts from.
const GENESIS: &str = "f1c6f6a78691696ab7bf56cac9d3bbc8a2b631bce50a44eae4752c66fbaa8974";

/// The control chain's root after the two action receipts.
const VIOLATING_ROOT_AFTER_ACTIONS: &str =
    "4e5c719788eca1e7e8f84a13a01c59069ed7f048e05254ed6322f4e4fd8d5dea";

/// The control chain's root after the governance decision.
const VIOLATING_ROOT_AFTER_DECISION: &str =
    "af3cfb9dcf49ed6a5c29591b3c16923987827f14075b4ec2dfdbdd7659b90d4d";

/// The digest of the governance decision payload on the control chain.
const VIOLATING_DECISION_DIGEST: &str =
    "6a59bb9ccfd24472dc92186548436698d44e81e29f6f47822a68e8d960a8c488";

/// The clean chain's root after the two action receipts.
const CLEAN_ROOT_AFTER_ACTIONS: &str =
    "14857c2dff392f8e975f44fe8aca00c4ddc64dc2c375e647a52a3ef7dc10baa6";

/// The clean chain's root after the governance decision.
const CLEAN_ROOT_AFTER_DECISION: &str =
    "5aeaf4a2ae1ff5842ca5eee5163742b9360abef6410ceeadc5e573d83e7202c5";

/// The digest of the governance decision payload on the clean chain.
const CLEAN_DECISION_DIGEST: &str =
    "2738b4e0766f0299966f1f749921600b8474e699b9c577af18b32954b497a676";

/// The contested chain's root after the decision and the dissent.
const CONTESTED_ROOT_AFTER_DISSENT: &str =
    "df420fdfc8977ee1d631fad77922560d538c8c288a1e96f639f8c6fb73592caf";

/// The digest of the governance dissent payload.
const CONTESTED_DISSENT_DIGEST: &str =
    "20e43dde569db08ca9e31fb74b60478a4b20e990bf8b584780725452a215abd0";

/// The resolved contested chain's root after Uphold, pinned from a real run.
const RESOLVED_ROOT_AFTER_UPHOLD: &str =
    "7b4f5bf22685ebed1c72d75fec1c4f3fcd2189e9b1e6f5028920d61188e01abc";

/// The digest of the governance resolution payload, pinned from a real run.
const RESOLVED_RESOLUTION_DIGEST: &str =
    "43296100808e2bbfc73395f9b0d97d1d3b6e1552711de153711cea126c694be4";

/// The exact rendered trail of the control chain.
const VIOLATING_RENDER: &str = r#"policy-chain governance trail
genesis: sha256 f1c6f6a78691696ab7bf56cac9d3bbc8a2b631bce50a44eae4752c66fbaa8974
#0 clinic-bot did read-patient-record: accepted; payload digest f609c7f1eb428a0ffec5be31b98b3d716733421578b4f10862cca3475e95b50d; chain head bf9a25814ff008b7ce1505c5990a2fdbcdfd7df4ed5c8b3251f141a0cf902d14
#1 clinic-bot did dispatch-external: accepted; payload digest 7904c5cc6ec119a3d480852eabcac905e2324213d534e7c34c78c90316fcb9d8; chain head 4e5c719788eca1e7e8f84a13a01c59069ed7f048e05254ed6322f4e4fd8d5dea
#2 governance decision by governance-bot: BREACH - rule PHI-EXFIL was violated at chain positions 0, 1; payload digest 6a59bb9ccfd24472dc92186548436698d44e81e29f6f47822a68e8d960a8c488; chain head af3cfb9dcf49ed6a5c29591b3c16923987827f14075b4ec2dfdbdd7659b90d4d
root af3cfb9dcf49ed6a5c29591b3c16923987827f14075b4ec2dfdbdd7659b90d4d (3 records)
"#;

#[test]
fn the_chain_starts_from_the_pinned_genesis() {
    let engine = common::violating_engine();
    assert_eq!(
        digest_hex(&engine.ledger().anchor().genesis_sha256),
        GENESIS
    );
}

#[test]
fn the_violating_chain_roots_are_pinned() {
    let mut engine = common::violating_engine();
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        VIOLATING_ROOT_AFTER_ACTIONS
    );
    let verdict = engine.evaluate();
    engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        VIOLATING_ROOT_AFTER_DECISION
    );
    assert_eq!(
        digest_hex(&engine.decisions()[0].payload_digest),
        VIOLATING_DECISION_DIGEST
    );
}

#[test]
fn the_clean_chain_roots_are_pinned() {
    let mut engine = common::clean_engine();
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        CLEAN_ROOT_AFTER_ACTIONS
    );
    let verdict = engine.evaluate();
    engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        CLEAN_ROOT_AFTER_DECISION
    );
    assert_eq!(
        digest_hex(&engine.decisions()[0].payload_digest),
        CLEAN_DECISION_DIGEST
    );
}

#[test]
fn the_contested_chain_root_and_dissent_digest_are_pinned() {
    let mut engine = common::clean_engine();
    let verdict = engine.evaluate();
    let decision_seq = engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    engine
        .contest(
            decision_seq,
            "auditor",
            "the export was authorised in writing on 2026-12-29",
            common::ts(common::T0 + 3),
        )
        .expect("the contest lands");
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        CONTESTED_ROOT_AFTER_DISSENT
    );
    assert_eq!(
        digest_hex(&engine.dissents()[0].payload_digest),
        CONTESTED_DISSENT_DIGEST
    );
}

#[test]
fn the_resolved_chain_root_and_resolution_digest_are_pinned() {
    let mut engine = common::clean_engine();
    let verdict = engine.evaluate();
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
    engine
        .resolve(
            dissent_seq,
            "board",
            policy_chain::ResolutionKind::Uphold,
            "the ruling stands",
            common::ts(common::T0 + 4),
        )
        .expect("the uphold lands");
    assert_eq!(
        digest_hex(&engine.ledger().root()),
        RESOLVED_ROOT_AFTER_UPHOLD
    );
    assert_eq!(
        digest_hex(&engine.resolutions()[0].payload_digest),
        RESOLVED_RESOLUTION_DIGEST
    );
}

#[test]
fn the_violating_chain_renders_exactly_as_pinned() {
    let mut engine = common::violating_engine();
    let verdict = engine.evaluate();
    engine
        .decide(verdict, common::ts(common::T0 + 2))
        .expect("the decision lands");
    assert_eq!(engine.render(), VIOLATING_RENDER);
}
