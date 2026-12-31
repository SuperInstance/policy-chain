//! Governance receipts: what the engine writes when it rules, and what it
//! writes when somebody contests the ruling.
//!
//! Two kinds of governance record live on the chain beside the ordinary
//! action receipts:
//!
//! - a **decision** (`governance-decision`), carrying the three-valued
//!   verdict the engine reached;
//! - a **dissent** (`governance-dissent`), carrying a contest of one
//!   decision.
//!
//! Both are ordinary receipts on the same hash chain, so both are covered by
//! the same tamper evidence as the actions they judge. The engine keeps the
//! payload bytes alongside each record, so a ruling and its contest stay
//! readable without a separate decoder; the chain carries the digest that
//! binds them.
//!
//! Decoding an exported chain image is not shipped in this stage: a decoded
//! rule id cannot be a `&'static str`, and the closed certificate vocabulary
//! honest-core uses carries rule ids as static strings. The engine therefore
//! keeps the bytes it wrote and can re-derive them, which is what
//! [`verdict_payload_is_intact`] and [`dissent_payload_is_intact`] check.
//!
//! The underlying chain domain belongs to `receipt-ledger`, by design: this
//! crate adds governance on top of that chain, it does not build a second
//! one.

use honest_core::Digest;

use crate::verdict::SequenceVerdict;

/// The action-kind label every governance decision receipt carries.
pub const DECISION_ACTION_KIND: &str = "governance-decision";

/// The action-kind label every governance dissent receipt carries.
pub const DISSENT_ACTION_KIND: &str = "governance-dissent";

/// The encoding tag of a governance decision payload.
pub const VERDICT_PAYLOAD_TAG: &[u8] = b"PCDV1";

/// The encoding tag of a governance dissent payload.
pub const DISSENT_PAYLOAD_TAG: &[u8] = b"PCDS1";

/// How a contest stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DissentResolution {
    /// No resolution mechanism ships in this stage: the contest stays open,
    /// the contested decision stands unchanged, and the contest itself
    /// remains on the record. A resolution mechanism that could never fire
    /// would itself be a rule that forbids nothing, so none is shipped.
    Unresolved,
}

/// A governance decision recorded on the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceDecision {
    /// The chain position the decision's receipt was stored at.
    pub seq: u64,
    /// The verdict the decision carries.
    pub verdict: SequenceVerdict,
    /// The decision's canonical payload bytes — the bytes the receipt's
    /// payload digest is taken over.
    pub payload: Vec<u8>,
    /// The digest of [`GovernanceDecision::payload`], as stored on the
    /// receipt.
    pub payload_digest: Digest,
    /// The chain head after the decision's receipt was appended.
    pub head: Digest,
}

impl GovernanceDecision {
    /// The rule this decision names, if it names one.
    pub fn rule_id(&self) -> Option<&'static str> {
        self.verdict.rule_id()
    }
}

/// A contest of a governance decision, recorded on the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceDissent {
    /// The chain position the dissent's receipt was stored at.
    pub seq: u64,
    /// The chain position of the decision being contested.
    pub decision_seq: u64,
    /// The chain head the contested decision left behind — the dissent is
    /// bound to that exact position in the chain's history.
    pub decision_head: Digest,
    /// Who filed the contest.
    pub contestant: &'static str,
    /// What the contest says.
    pub reason: String,
    /// The dissent's canonical payload bytes.
    pub payload: Vec<u8>,
    /// The digest of [`GovernanceDissent::payload`], as stored on the receipt.
    pub payload_digest: Digest,
    /// The chain head after the dissent's receipt was appended.
    pub head: Digest,
    /// How the contest stands.
    pub resolution: DissentResolution,
}

impl GovernanceDissent {
    /// Whether the contest has been resolved.
    ///
    /// In this stage it never has: there is no resolution mechanism, so the
    /// contested decision stands and the contest remains readable.
    pub fn is_resolved(&self) -> bool {
        !matches!(self.resolution, DissentResolution::Unresolved)
    }
}

/// Encode a verdict as a governance decision payload.
///
/// Canonical layout (tag `PCDV1`, length-prefixed UTF-8, little-endian
/// integers, no floats — the family's certificate-row conventions):
///
/// ```text
/// "PCDV1"
/// code        u8   0 = clear | 1 = open | 2 = breach
/// rule_id     u32 len ‖ UTF-8 bytes   (empty for a clear chain)
/// arg         u64 LE                   (open: prefix length; breach: witness count)
/// witness     arg × u64 LE             (breach only)
/// ```
pub fn encode_verdict_payload(verdict: &SequenceVerdict) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(VERDICT_PAYLOAD_TAG);
    let (code, rule_id, arg, witness): (u8, &str, u64, &[u64]) = match verdict {
        SequenceVerdict::Clear => (0, "", 0, &[]),
        SequenceVerdict::Open {
            rule_id,
            matched_prefix,
        } => (1, rule_id, *matched_prefix as u64, &[]),
        SequenceVerdict::Breach { rule_id, witness } => (2, rule_id, witness.len() as u64, witness),
    };
    out.push(code);
    out.extend_from_slice(&(rule_id.len() as u32).to_le_bytes());
    out.extend_from_slice(rule_id.as_bytes());
    out.extend_from_slice(&arg.to_le_bytes());
    for position in witness {
        out.extend_from_slice(&position.to_le_bytes());
    }
    out
}

/// Encode a dissent as a governance dissent payload.
///
/// Canonical layout (tag `PCDS1`):
///
/// ```text
/// "PCDS1"
/// decision_seq   u64 LE
/// decision_head  32 bytes
/// reason         u32 len ‖ UTF-8 bytes
/// ```
pub fn encode_dissent_payload(decision_seq: u64, decision_head: &Digest, reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DISSENT_PAYLOAD_TAG);
    out.extend_from_slice(&decision_seq.to_le_bytes());
    out.extend_from_slice(decision_head);
    out.extend_from_slice(&(reason.len() as u32).to_le_bytes());
    out.extend_from_slice(reason.as_bytes());
    out
}

/// Whether the stored decision payload is exactly the bytes this verdict
/// encodes to.
///
/// This is the integrity check for a governance decision: the digest the
/// chain carries is taken over these bytes, so if they re-derive, the
/// record's contents still agree with the ruling it names.
pub fn verdict_payload_is_intact(payload: &[u8], verdict: &SequenceVerdict) -> bool {
    payload == encode_verdict_payload(verdict).as_slice()
}

/// Whether the stored dissent payload is exactly the bytes this contest
/// encodes to.
pub fn dissent_payload_is_intact(
    payload: &[u8],
    decision_seq: u64,
    decision_head: &Digest,
    reason: &str,
) -> bool {
    payload == encode_dissent_payload(decision_seq, decision_head, reason).as_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_decision_payload_is_deterministic_and_intact() {
        let breach = SequenceVerdict::Breach {
            rule_id: "PHI-EXFIL",
            witness: vec![0, 1],
        };
        let bytes = encode_verdict_payload(&breach);
        assert_eq!(&bytes[..5], VERDICT_PAYLOAD_TAG);
        assert_eq!(bytes, encode_verdict_payload(&breach));
        assert!(verdict_payload_is_intact(&bytes, &breach));
    }

    #[test]
    fn a_clear_decision_payload_carries_no_rule() {
        let bytes = encode_verdict_payload(&SequenceVerdict::Clear);
        assert!(verdict_payload_is_intact(&bytes, &SequenceVerdict::Clear));
    }

    #[test]
    fn the_dissent_payload_binds_the_decision_it_contests() {
        let head = [7u8; 32];
        let bytes = encode_dissent_payload(2, &head, "a reason");
        assert_eq!(&bytes[..5], DISSENT_PAYLOAD_TAG);
        assert!(dissent_payload_is_intact(&bytes, 2, &head, "a reason"));
        assert!(!dissent_payload_is_intact(&bytes, 3, &head, "a reason"));
        assert!(!dissent_payload_is_intact(
            &bytes,
            2,
            &head,
            "another reason"
        ));
        assert!(!dissent_payload_is_intact(
            &bytes, 2, &[8u8; 32], "a reason"
        ));
    }
}
