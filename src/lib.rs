//! # policy-chain
//!
//! Governance over a chain of receipts: rules that forbid **sequences** of
//! actions, not single actions.
//!
//! A single-action gate asks "may this action happen?" and answers yes, no,
//! or "the information to tell is missing". That question has a blind spot:
//! some things are wrong only as a *sequence*. Reading a patient record is
//! fine. Sending it to an outside party is fine. Reading it and then sending
//! it away is not, and neither half of it is individually forbidden.
//!
//! This crate closes that gap. A rule names an ordered pattern of steps; the
//! engine folds a receipt chain against the rule set and answers with one of
//! three values:
//!
//! | verdict | honest-core `Verdict` | meaning |
//! |---|---|---|
//! | [`SequenceVerdict::Clear`] | `Accept` | nothing stands against the chain |
//! | [`SequenceVerdict::Open`] | `Inconclusive` | the first steps of a forbidden pattern have landed, but the pattern is not complete |
//! | [`SequenceVerdict::Breach`] | `Refuse(Refusal::Infeasible)` with a certificate naming the rule | a forbidden pattern completed on the chain |
//!
//! `Open` is the third value that the single-action layer never needs. A
//! chain can hold the first half of a forbidden sequence and nothing else:
//! that is not a breach, and it is not clean either, so it is reported as
//! neither. It refuses closed — it is never reported as an acceptance, and a
//! chain in that state does not certify.
//!
//! ## What the engine does with its answer
//!
//! It writes the answer onto the chain as a **governance decision**, beside
//! the action receipts and never in place of them. A breaching action stays
//! on the chain: evidence is never destroyed. Refusal is a verdict about the
//! chain, not a deletion from it.
//!
//! A decision can be **contested**. The contest is written as a governance
//! dissent, bound to the decision's position and the chain head that decision
//! left behind. The decision is not changed by the contest — a contest is a
//! permission to disagree, not an exercise of power over the record — and
//! nothing erases the contest: an overruled position stays readable in the
//! engine's records, on the chain, and in the rendering.
//!
//! A governance authority may **settle** a contest by Uphold or
//! Overrule-with-reason. Both outcomes are receipted beside the original
//! decision, which stands. A resolved contest unblocks certify when the
//! chain is otherwise certifiable and the resolution receipt is present. An
//! unresolved contest still blocks. An overrule never launders a breach.
//!
//! ## Example
//!
//! ```
//! use policy_chain::{PatternStep, PolicyEngine, PolicyRule, SequencePattern, SequenceVerdict};
//! use receipt_ledger::{payload_sha256, Hlc, Receipt, Verdict};
//!
//! let rule = PolicyRule::new(
//!     "PHI-EXFIL",
//!     SequencePattern::new(vec![
//!         PatternStep::new("read-patient-record").unwrap(),
//!         PatternStep::new("dispatch-external").unwrap(),
//!     ])
//!     .unwrap(),
//! )
//! .unwrap();
//!
//! let mut engine = PolicyEngine::new("governance-bot", vec![rule]).unwrap();
//! let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
//!
//! engine
//!     .record(Receipt::new(
//!         "clinic-bot",
//!         "read-patient-record",
//!         payload_sha256(b"chart-17"),
//!         Verdict::Accept,
//!         ts,
//!         None,
//!     ))
//!     .unwrap();
//! engine
//!     .record(Receipt::new(
//!         "clinic-bot",
//!         "dispatch-external",
//!         payload_sha256(b"payload-42"),
//!         Verdict::Accept,
//!         ts + 1,
//!         None,
//!     ))
//!     .unwrap();
//!
//! match engine.evaluate() {
//!     SequenceVerdict::Breach { rule_id, witness } => {
//!         assert_eq!(rule_id, "PHI-EXFIL");
//!         assert_eq!(witness, vec![0, 1]);
//!     }
//!     other => panic!("expected a breach, got {other:?}"),
//! }
//! ```
//!
//! ## Composition (not duplication)
//!
//! - `receipt-ledger 0.2.0` (by version): the `Ledger` and `Receipt` this
//!   crate records on — the domain-separated SHA-256 chain, its verifier, its
//!   canonical export image, and `Ledger::from_bytes`. The chain mechanism is
//!   theirs; this crate adds governance on top of it, not a second chain.
//! - `honest-core 0.1.2` (by version): the closed `Verdict` and `Refusal`
//!   vocabulary this crate's three-valued verdict maps onto, and the typed
//!   `Cert` whose `rule` field names the rule that was violated.
//! - `constraint-gate 0.1.0` (by version): the single-action admission
//!   organ whose three-valued admission this crate's three-valued verdict
//!   deliberately mirrors at the sequence layer, and whose
//!   `Proposal` this crate's pre-append check reads.
//! - Zero third-party dependencies beyond our own crates.
//!
//! ## What this does not do
//!
//! - It ships no rule that could not fire and no rule that fires on
//!   everything: the constructors refuse both, and every shipped rule has a
//!   constructible failure mode with a test that fires it.
//! - It reads an exported chain image back through `Ledger::from_bytes` and
//!   resumes `evaluate` on the decoded chain. A successful decode is internal
//!   consistency, not an anchor check. Governance payload bytes are not in
//!   the image, so a decoded engine does not recover the decisions it did
//!   not write. A caller who already holds payload bytes may install a
//!   decoder hook; that hook is not a chain-image decoder.
//! - An overrule never turns a Breach into Clear. The Breach witness stays
//!   on the chain.
//! - The rules it ships are **seeded statutes**, stipulated at construction.
//!   They are not grown out of recorded conflicts, and nothing here claims
//!   they are.
//!
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod engine;
pub mod governance;
pub mod policy;
pub mod rule;
pub mod verdict;

pub use engine::{
    Certification, CertificationFault, DissentError, ImageError, PolicyEngine, ResolutionError,
    CERTIFICATION_CERT_KIND, CERTIFICATION_CERT_UNIT,
};
pub use governance::{
    dissent_payload_is_intact, encode_dissent_payload, encode_resolution_payload,
    encode_verdict_payload, resolution_payload_is_intact, verdict_payload_is_intact,
    DissentResolution, GovernanceDecision, GovernanceDissent, GovernanceResolution, ResolutionKind,
    DECISION_ACTION_KIND, DISSENT_ACTION_KIND, DISSENT_PAYLOAD_TAG, RESOLUTION_ACTION_KIND,
    RESOLUTION_PAYLOAD_TAG, VERDICT_PAYLOAD_TAG,
};
pub use policy::{Policy, PolicyError};
pub use rule::{
    standard_rules, NegativePattern, PatternStep, PolicyRule, RuleError, SequencePattern,
};
pub use verdict::{SequenceVerdict, BREACH_CERT_KIND, BREACH_CERT_UNIT};

pub use constraint_gate::Proposal;
pub use honest_core::{Anchor, Cert, Digest, Outcome, Refusal, Value, Verdict};
pub use receipt_ledger::{
    digest_hex, payload_sha256, DecodeError, Hlc, Ledger, PushError, Receipt,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
