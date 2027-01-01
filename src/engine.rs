//! The engine: a policy, a chain, and the governance records written on it.
//!
//! The engine owns a `receipt-ledger` ledger and a rule set. It reads the
//! chain, reaches a three-valued verdict, and writes that verdict onto the
//! chain as a governance decision — beside the action receipts, never in
//! place of them. A breaching action stays on the chain: evidence is never
//! destroyed. Refusal is a verdict about the chain, not a deletion from it.
//!
//! A decision may be contested. The contest is written as a governance
//! dissent, bound to the decision's position and the chain head that
//! decision left behind. Nothing erases it: an overruled contest stays
//! readable in the engine's records, on the chain, and in the rendering.
//!
//! A governance authority may settle a contest by Uphold or
//! Overrule-with-reason. Both outcomes are receipted beside the original
//! decision. The decision stands. A resolved contest unblocks certify when
//! the chain is otherwise certifiable and the resolution receipt is
//! present. An unresolved contest still blocks. An overrule never launders
//! a breach.

use std::sync::Arc;

use constraint_gate::Proposal;
use honest_core::{Cert, Digest, Value, Verdict};
use receipt_ledger::{digest_hex, payload_sha256, DecodeError, Ledger, PushError, Receipt};

use crate::governance::{
    encode_dissent_payload, encode_resolution_payload, encode_verdict_payload, DissentResolution,
    GovernanceDecision, GovernanceDissent, GovernanceResolution, ResolutionKind,
    DECISION_ACTION_KIND, DISSENT_ACTION_KIND, RESOLUTION_ACTION_KIND,
};
use crate::policy::{Policy, PolicyError};
use crate::rule::{PolicyRule, ScanHooks};
use crate::verdict::SequenceVerdict;

/// Why a certification was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificationFault {
    /// A governance-decision receipt sits on the chain that this engine did
    /// not write. Such a record was pushed straight onto the ledger, so
    /// nothing vouches for its contents.
    UnstructuredDecision {
        /// The chain position of the unvouched record.
        seq: u64,
    },
    /// A governance-dissent receipt sits on the chain that this engine did
    /// not write.
    UnstructuredDissent {
        /// The chain position of the unvouched record.
        seq: u64,
    },
    /// A governance-resolution receipt sits on the chain that this engine
    /// did not write.
    UnstructuredResolution {
        /// The chain position of the unvouched record.
        seq: u64,
    },
    /// A rule's pattern completed on the chain.
    Breach {
        /// The rule that was violated.
        rule_id: &'static str,
        /// The exact chain positions that witness the violation.
        witness: Vec<u64>,
    },
    /// A rule's pattern is partially matched: the chain is not admitted from
    /// the moment the prefix lands, so it is not certified either.
    Open {
        /// The rule whose pattern is partially matched.
        rule_id: &'static str,
        /// How many of that rule's steps have landed.
        matched_prefix: usize,
    },
    /// A contest of a decision stands unresolved.
    ///
    /// A decision that is still contested is not certified: otherwise
    /// governance could launder a contested ruling by certifying around it.
    UnresolvedDissent {
        /// The chain position of the contested decision.
        decision_seq: u64,
        /// The chain position of the contest.
        dissent_seq: u64,
    },
    /// A contest is marked resolved, but the matching resolution receipt is
    /// not present on the chain.
    ///
    /// A resolved-contest fixture certifies only with the resolution
    /// receipt present. Memory of a resolution is not a substitute for the
    /// receipt.
    MissingResolutionReceipt {
        /// The chain position of the contest.
        dissent_seq: u64,
        /// The chain position the engine recorded for the resolution, if
        /// the engine still holds a resolution record.
        resolution_seq: Option<u64>,
    },
    /// A dissent's binding disagrees with the contested decision's stored
    /// chain head.
    ///
    /// **Unreachable through this stage's public API.** `contest` takes the
    /// head from the stored decision itself, so a disagreement cannot be
    /// constructed. The variant is declared and documented so that it is
    /// never mistaken for a constraint that fires; it exists for a later
    /// stage that can read an externally supplied dissent payload.
    DecisionRefMismatch {
        /// The chain position of the dissent.
        dissent_seq: u64,
    },
}

impl core::fmt::Display for CertificationFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnstructuredDecision { seq } => {
                write!(f, "governance decision at position {seq} was not written by this engine")
            }
            Self::UnstructuredDissent { seq } => {
                write!(f, "governance dissent at position {seq} was not written by this engine")
            }
            Self::UnstructuredResolution { seq } => {
                write!(
                    f,
                    "governance resolution at position {seq} was not written by this engine"
                )
            }
            Self::Breach { rule_id, witness } => {
                let positions: Vec<String> = witness.iter().map(|p| p.to_string()).collect();
                write!(f, "rule {rule_id} was violated at chain positions {}", positions.join(", "))
            }
            Self::Open {
                rule_id,
                matched_prefix,
            } => write!(
                f,
                "the first {matched_prefix} step(s) of rule {rule_id} have landed; the pattern is not complete"
            ),
            Self::UnresolvedDissent {
                decision_seq,
                dissent_seq,
            } => write!(
                f,
                "decision at position {decision_seq} is contested by the dissent at position {dissent_seq} and the contest is unresolved"
            ),
            Self::MissingResolutionReceipt {
                dissent_seq,
                resolution_seq,
            } => match resolution_seq {
                Some(seq) => write!(
                    f,
                    "contest at position {dissent_seq} is marked resolved, but the resolution receipt at position {seq} is not present on the chain"
                ),
                None => write!(
                    f,
                    "contest at position {dissent_seq} is marked resolved, but no resolution receipt is present on the chain"
                ),
            },
            Self::DecisionRefMismatch { dissent_seq } => {
                write!(f, "dissent at position {dissent_seq} does not bind the decision it contests")
            }
        }
    }
}

impl std::error::Error for CertificationFault {}

/// Why a contest was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DissentError {
    /// No governance decision with that chain position was written by this
    /// engine, so there is nothing to contest.
    UnknownDecision {
        /// The chain position that was named.
        seq: u64,
    },
    /// The contestant's label was empty: an unattributed contest.
    EmptyContestant,
    /// The contest stated no reason: a contest nobody can read is not a
    /// contest that can be answered.
    EmptyReason,
    /// The chain refused the dissent receipt.
    ///
    /// **Unreachable through this stage's public API.** The contestant's
    /// label is checked before the push and the dissent action kind is a
    /// non-empty constant, so the ledger has no reason to refuse. The
    /// variant is declared rather than left to a panic.
    ChainRejected,
}

impl core::fmt::Display for DissentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDecision { seq } => {
                write!(f, "no governance decision at chain position {seq}")
            }
            Self::EmptyContestant => f.write_str("contestant label is empty"),
            Self::EmptyReason => f.write_str("contest states no reason"),
            Self::ChainRejected => f.write_str("the chain refused the dissent receipt"),
        }
    }
}

impl std::error::Error for DissentError {}

/// Why a resolution was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionError {
    /// No contest with that chain position was written by this engine.
    UnknownDissent {
        /// The chain position that was named.
        seq: u64,
    },
    /// The authority's label was empty: unattributed settlement.
    EmptyAuthority,
    /// The resolution stated no reason.
    EmptyReason,
    /// The contest was already settled. A second resolution would rewrite
    /// the first.
    AlreadyResolved {
        /// The chain position of the contest.
        dissent_seq: u64,
    },
    /// The chain refused the resolution receipt.
    ///
    /// **Unreachable through this stage's public API.** The authority's
    /// label is checked before the push and the resolution action kind is a
    /// non-empty constant, so the ledger has no reason to refuse.
    ChainRejected,
}

impl core::fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDissent { seq } => {
                write!(f, "no governance dissent at chain position {seq}")
            }
            Self::EmptyAuthority => f.write_str("resolution authority label is empty"),
            Self::EmptyReason => f.write_str("resolution states no reason"),
            Self::AlreadyResolved { dissent_seq } => {
                write!(f, "contest at position {dissent_seq} is already resolved")
            }
            Self::ChainRejected => f.write_str("the chain refused the resolution receipt"),
        }
    }
}

impl std::error::Error for ResolutionError {}

/// Why an exported chain image could not become an engine.
///
/// A successful decode is not one of these faults, and it is not an anchor
/// check either. Decode reads the image. Anchor verification is a separate
/// call on the decoded ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    /// The governance actor or the rule set was refused.
    Policy(PolicyError),
    /// The image failed strict decode. A record fault names the exact index.
    Decode(DecodeError),
}

impl ImageError {
    /// The record index this fault names, when decode named one.
    ///
    /// Header faults and policy faults name no record index.
    pub fn record_index(self) -> Option<usize> {
        match self {
            Self::Policy(_) => None,
            Self::Decode(err) => err.record_index(),
        }
    }
}

impl core::fmt::Display for ImageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "{err}"),
            Self::Decode(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(err) => Some(err),
            Self::Decode(err) => Some(err),
        }
    }
}

/// A chain that passed certification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certification {
    /// The certificate the certification carries.
    pub cert: Cert,
    /// The certified chain's root digest.
    pub root: Digest,
    /// How many records the certified chain holds.
    pub records: usize,
}

/// The certificate kind a certification carries.
pub const CERTIFICATION_CERT_KIND: &str = "policy-chain";

/// The certificate unit a certification carries.
pub const CERTIFICATION_CERT_UNIT: &str = "sequence-certification";

type PayloadDecoderFn = dyn Fn(&Digest) -> Option<Vec<u8>>;
type FieldReaderFn = dyn Fn(&[u8], &str) -> Option<Vec<u8>>;

/// A policy engine: a rule set, a chain, and the governance records written
/// on that chain.
#[derive(Clone)]
pub struct PolicyEngine {
    policy: Policy,
    ledger: Ledger,
    decisions: Vec<GovernanceDecision>,
    dissents: Vec<GovernanceDissent>,
    resolutions: Vec<GovernanceResolution>,
    payload_decoder: Option<Arc<PayloadDecoderFn>>,
    field_reader: Option<Arc<FieldReaderFn>>,
}

impl core::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PolicyEngine")
            .field("policy", &self.policy)
            .field("ledger", &self.ledger)
            .field("decisions", &self.decisions)
            .field("dissents", &self.dissents)
            .field("resolutions", &self.resolutions)
            .field("payload_decoder", &self.payload_decoder.is_some())
            .field("field_reader", &self.field_reader.is_some())
            .finish()
    }
}

impl PolicyEngine {
    /// An engine over the given rules, on a fresh chain.
    pub fn new(actor: &'static str, rules: Vec<PolicyRule>) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: Policy::new(actor, rules)?,
            ledger: Ledger::new(),
            decisions: Vec::new(),
            dissents: Vec::new(),
            resolutions: Vec::new(),
            payload_decoder: None,
            field_reader: None,
        })
    }

    /// An engine over the given rules, on a caller's existing chain.
    ///
    /// The chain outlives any engine instance: a new engine over the same
    /// chain sees everything that was recorded before it.
    pub fn with_ledger(
        actor: &'static str,
        rules: Vec<PolicyRule>,
        ledger: Ledger,
    ) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: Policy::new(actor, rules)?,
            ledger,
            decisions: Vec::new(),
            dissents: Vec::new(),
            resolutions: Vec::new(),
            payload_decoder: None,
            field_reader: None,
        })
    }

    /// Decode an exported chain image and resume evaluation on it.
    ///
    /// The image is read by [`Ledger::from_bytes`]. A successful decode means
    /// the image is internally consistent. It is not an anchor check, and it
    /// is not a plain OK. Call [`Ledger::verify`] on [`PolicyEngine::ledger`]
    /// with an anchor read out of band. Without an anchor, report that check
    /// as `OK-UNANCHORED`.
    ///
    /// The decoded engine holds the chain and the caller-supplied rules. Rule
    /// ids on the verdict are those caller-supplied ids. The image does not
    /// store governance payload bytes, so this engine starts with no
    /// in-memory decision, dissent, or resolution records, the same way
    /// [`PolicyEngine::with_ledger`] does. [`PolicyEngine::evaluate`] can
    /// resume. A contest of a decision this engine did not write is refused
    /// with [`DissentError::UnknownDecision`].
    pub fn from_image(
        actor: &'static str,
        rules: Vec<PolicyRule>,
        image: &[u8],
    ) -> Result<Self, ImageError> {
        let ledger = Ledger::from_bytes(image).map_err(ImageError::Decode)?;
        Self::with_ledger(actor, rules, ledger).map_err(ImageError::Policy)
    }

    /// Install a caller-supplied decoder from payload digest to payload
    /// bytes.
    ///
    /// The chain stores digests, not bytes. This hook lets a caller who
    /// already holds the bytes answer payload-field relations. It does not
    /// read an exported chain image.
    pub fn set_payload_decoder<F>(&mut self, decoder: F)
    where
        F: Fn(&Digest) -> Option<Vec<u8>> + 'static,
    {
        self.payload_decoder = Some(Arc::new(decoder));
    }

    /// Install a caller-supplied reader from payload bytes and a field name
    /// to that field's bytes.
    pub fn set_payload_field_reader<F>(&mut self, reader: F)
    where
        F: Fn(&[u8], &str) -> Option<Vec<u8>> + 'static,
    {
        self.field_reader = Some(Arc::new(reader));
    }

    /// The engine's rule set.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The chain the engine records on.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Mutable access to the chain.
    ///
    /// A caller can push a record straight onto the chain this way. Such a
    /// record is not vouched for by the engine, and certification says so:
    /// a governance record written this way is reported as unstructured.
    pub fn ledger_mut(&mut self) -> &mut Ledger {
        &mut self.ledger
    }

    /// The governance decisions this engine wrote, in the order they were
    /// written.
    pub fn decisions(&self) -> &[GovernanceDecision] {
        &self.decisions
    }

    /// The contests this engine recorded, in the order they were filed.
    pub fn dissents(&self) -> &[GovernanceDissent] {
        &self.dissents
    }

    /// The resolutions this engine wrote, in the order they were written.
    pub fn resolutions(&self) -> &[GovernanceResolution] {
        &self.resolutions
    }

    /// The contest of one decision, if it was contested.
    pub fn dissent_for(&self, decision_seq: u64) -> Option<&GovernanceDissent> {
        self.dissents
            .iter()
            .find(|d| d.decision_seq == decision_seq)
    }

    /// The resolution of one contest, if it was settled.
    pub fn resolution_for(&self, dissent_seq: u64) -> Option<&GovernanceResolution> {
        self.resolutions
            .iter()
            .find(|r| r.dissent_seq == dissent_seq)
    }

    fn scan_hooks(&self) -> ScanHooks<'_> {
        ScanHooks {
            decoder: self
                .payload_decoder
                .as_ref()
                .map(|decoder| decoder.as_ref() as &dyn Fn(&Digest) -> Option<Vec<u8>>),
            field_reader: self
                .field_reader
                .as_ref()
                .map(|reader| reader.as_ref() as &dyn Fn(&[u8], &str) -> Option<Vec<u8>>),
        }
    }

    /// Fold the chain against the rule set.
    pub fn evaluate(&self) -> SequenceVerdict {
        self.policy
            .evaluate_with_hooks(&self.ledger, self.scan_hooks())
    }

    /// Ask what the chain would become if `proposal` were appended.
    pub fn check_proposal(&self, proposal: &Proposal) -> SequenceVerdict {
        self.policy
            .check_proposal_with_hooks(&self.ledger, proposal, self.scan_hooks())
    }

    /// Record an action receipt on the chain; returns its chain position.
    pub fn record(&mut self, receipt: Receipt) -> Result<u64, PushError> {
        self.ledger.push(receipt)?;
        Ok(self.ledger.len() as u64 - 1)
    }

    /// Write a governance decision onto the chain; returns its position.
    ///
    /// The decision's receipt carries the honest-core mapping of the verdict:
    /// `Accept` for a clean chain, `Inconclusive` for an open one, and
    /// `Refuse(Refusal::Infeasible)` with a certificate naming the violated
    /// rule for a breach.
    pub fn decide(
        &mut self,
        verdict: SequenceVerdict,
        timestamp_logical: u64,
    ) -> Result<u64, PushError> {
        let payload = encode_verdict_payload(&verdict);
        let payload_digest = payload_sha256(&payload);
        let receipt = Receipt::new(
            self.policy.actor(),
            DECISION_ACTION_KIND,
            payload_digest,
            verdict.to_verdict(),
            timestamp_logical,
            None,
        );
        let head = self.ledger.push(receipt)?;
        let seq = self.ledger.len() as u64 - 1;
        self.decisions.push(GovernanceDecision {
            seq,
            verdict,
            payload,
            payload_digest,
            head,
        });
        Ok(seq)
    }

    /// Contest a governance decision; returns the contest's chain position.
    ///
    /// The contest is written as a governance dissent bound to the
    /// decision's position and the chain head that decision left behind. The
    /// decision itself is not changed: a contest is a permission to disagree,
    /// not an exercise of power over the record.
    pub fn contest(
        &mut self,
        decision_seq: u64,
        contestant: &'static str,
        reason: &str,
        timestamp_logical: u64,
    ) -> Result<u64, DissentError> {
        if contestant.is_empty() {
            return Err(DissentError::EmptyContestant);
        }
        if reason.is_empty() {
            return Err(DissentError::EmptyReason);
        }
        let decision = self
            .decisions
            .iter()
            .find(|d| d.seq == decision_seq)
            .ok_or(DissentError::UnknownDecision { seq: decision_seq })?;
        let decision_head = decision.head;
        let payload = encode_dissent_payload(decision_seq, &decision_head, reason);
        let payload_digest = payload_sha256(&payload);
        let receipt = Receipt::new(
            contestant,
            DISSENT_ACTION_KIND,
            payload_digest,
            Verdict::Inconclusive,
            timestamp_logical,
            None,
        );
        let head = self
            .ledger
            .push(receipt)
            .map_err(|_| DissentError::ChainRejected)?;
        let seq = self.ledger.len() as u64 - 1;
        self.dissents.push(GovernanceDissent {
            seq,
            decision_seq,
            decision_head,
            contestant,
            reason: reason.to_string(),
            payload,
            payload_digest,
            head,
            resolution: DissentResolution::Unresolved,
        });
        Ok(seq)
    }

    /// Settle a contest; returns the resolution's chain position.
    ///
    /// Uphold and Overrule are both receipted beside the original decision.
    /// The decision stands. The contest remains on the record. An overrule
    /// records dissent; it never rewrites a Breach into Clear.
    pub fn resolve(
        &mut self,
        dissent_seq: u64,
        authority: &'static str,
        kind: ResolutionKind,
        reason: &str,
        timestamp_logical: u64,
    ) -> Result<u64, ResolutionError> {
        if authority.is_empty() {
            return Err(ResolutionError::EmptyAuthority);
        }
        if reason.is_empty() {
            return Err(ResolutionError::EmptyReason);
        }
        let dissent = self
            .dissents
            .iter()
            .find(|d| d.seq == dissent_seq)
            .ok_or(ResolutionError::UnknownDissent { seq: dissent_seq })?;
        if dissent.is_resolved() {
            return Err(ResolutionError::AlreadyResolved { dissent_seq });
        }
        let decision_seq = dissent.decision_seq;
        let dissent_head = dissent.head;
        let payload =
            encode_resolution_payload(dissent_seq, decision_seq, &dissent_head, kind, reason);
        let payload_digest = payload_sha256(&payload);
        let receipt = Receipt::new(
            authority,
            RESOLUTION_ACTION_KIND,
            payload_digest,
            Verdict::Inconclusive,
            timestamp_logical,
            None,
        );
        let head = self
            .ledger
            .push(receipt)
            .map_err(|_| ResolutionError::ChainRejected)?;
        let seq = self.ledger.len() as u64 - 1;
        if let Some(dissent) = self.dissents.iter_mut().find(|d| d.seq == dissent_seq) {
            dissent.resolution = kind.as_dissent_resolution();
        }
        self.resolutions.push(GovernanceResolution {
            seq,
            dissent_seq,
            decision_seq,
            dissent_head,
            authority,
            kind,
            reason: reason.to_string(),
            payload,
            payload_digest,
            head,
        });
        Ok(seq)
    }

    /// Certify the chain.
    ///
    /// A chain is certified only when nothing stands against it: no rule is
    /// violated, no forbidden prefix has landed, every governance record on
    /// the chain was written by this engine, no contest is outstanding, and
    /// every resolved contest still has its resolution receipt on the chain.
    pub fn certify(&self) -> Result<Certification, CertificationFault> {
        for entry in self.ledger.iter() {
            let seq = entry.receipt.seq;
            if entry.receipt.action_kind == DECISION_ACTION_KIND
                && !self.decisions.iter().any(|d| d.seq == seq)
            {
                return Err(CertificationFault::UnstructuredDecision { seq });
            }
            if entry.receipt.action_kind == DISSENT_ACTION_KIND
                && !self.dissents.iter().any(|d| d.seq == seq)
            {
                return Err(CertificationFault::UnstructuredDissent { seq });
            }
            if entry.receipt.action_kind == RESOLUTION_ACTION_KIND
                && !self.resolutions.iter().any(|r| r.seq == seq)
            {
                return Err(CertificationFault::UnstructuredResolution { seq });
            }
        }
        match self.evaluate() {
            SequenceVerdict::Breach { rule_id, witness } => {
                return Err(CertificationFault::Breach { rule_id, witness })
            }
            SequenceVerdict::Open {
                rule_id,
                matched_prefix,
            } => {
                return Err(CertificationFault::Open {
                    rule_id,
                    matched_prefix,
                })
            }
            SequenceVerdict::Clear => {}
        }
        for dissent in &self.dissents {
            if !dissent.is_resolved() {
                return Err(CertificationFault::UnresolvedDissent {
                    decision_seq: dissent.decision_seq,
                    dissent_seq: dissent.seq,
                });
            }
            let resolution = self.resolution_for(dissent.seq);
            let receipt_present = resolution
                .and_then(|resolution| {
                    self.ledger.get(resolution.seq as usize).map(|entry| {
                        entry.receipt.action_kind == RESOLUTION_ACTION_KIND
                            && entry.receipt.payload_digest == resolution.payload_digest
                    })
                })
                .unwrap_or(false);
            if !receipt_present {
                return Err(CertificationFault::MissingResolutionReceipt {
                    dissent_seq: dissent.seq,
                    resolution_seq: resolution.map(|resolution| resolution.seq),
                });
            }
        }
        Ok(Certification {
            cert: Cert {
                kind: CERTIFICATION_CERT_KIND,
                unit: CERTIFICATION_CERT_UNIT,
                bound: Value::int(1),
                rule: None,
            },
            root: self.ledger.root(),
            records: self.ledger.len(),
        })
    }

    /// The chain as a human reads it: one line per record, with the
    /// governance rulings, contests and resolutions spelled out.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("policy-chain governance trail\n");
        out.push_str(&format!(
            "genesis: sha256 {}\n",
            digest_hex(&self.ledger.anchor().genesis_sha256)
        ));
        for entry in self.ledger.iter() {
            let seq = entry.receipt.seq;
            if let Some(decision) = self.decisions.iter().find(|d| d.seq == seq) {
                out.push_str(&format!(
                    "#{seq} governance decision by {}: {} - {}; payload digest {}; chain head {}\n",
                    entry.receipt.actor,
                    decision.verdict.code(),
                    describe_verdict(&decision.verdict),
                    digest_hex(&decision.payload_digest),
                    digest_hex(&entry.head),
                ));
            } else if let Some(dissent) = self.dissents.iter().find(|d| d.seq == seq) {
                let standing = match dissent.resolution {
                    DissentResolution::Unresolved => {
                        "unresolved; the decision stands and the contest remains on the record"
                    }
                    DissentResolution::Upheld => {
                        "upheld; the decision stands and the contest remains on the record"
                    }
                    DissentResolution::Overruled => {
                        "overruled; the decision stands and the contest remains on the record"
                    }
                };
                out.push_str(&format!(
                    "#{seq} governance dissent by {} contesting decision #{}: \"{}\" - {}; payload digest {}; chain head {}\n",
                    dissent.contestant,
                    dissent.decision_seq,
                    dissent.reason,
                    standing,
                    digest_hex(&dissent.payload_digest),
                    digest_hex(&entry.head),
                ));
            } else if let Some(resolution) = self.resolutions.iter().find(|r| r.seq == seq) {
                out.push_str(&format!(
                    "#{seq} governance resolution by {} of dissent #{}: {} - \"{}\"; the decision stands; payload digest {}; chain head {}\n",
                    resolution.authority,
                    resolution.dissent_seq,
                    resolution.kind.label(),
                    resolution.reason,
                    digest_hex(&resolution.payload_digest),
                    digest_hex(&entry.head),
                ));
            } else {
                out.push_str(&format!(
                    "#{seq} {} did {}: {}; payload digest {}; chain head {}\n",
                    entry.receipt.actor,
                    entry.receipt.action_kind,
                    verdict_phrase(&entry.receipt.verdict),
                    digest_hex(&entry.receipt.payload_digest),
                    digest_hex(&entry.head),
                ));
            }
        }
        let records = self.ledger.len();
        out.push_str(&format!(
            "root {} ({} {})\n",
            digest_hex(&self.ledger.root()),
            records,
            if records == 1 { "record" } else { "records" }
        ));
        out
    }
}

/// A plain-language phrase for a chain verdict.
fn describe_verdict(verdict: &SequenceVerdict) -> String {
    match verdict {
        SequenceVerdict::Clear => "no rule found evidence against this chain".to_string(),
        SequenceVerdict::Open {
            rule_id,
            matched_prefix,
        } => format!(
            "the first {matched_prefix} step(s) of rule {rule_id} have landed; the pattern is not complete"
        ),
        SequenceVerdict::Breach { rule_id, witness } => {
            let positions: Vec<String> = witness.iter().map(|p| p.to_string()).collect();
            format!(
                "rule {rule_id} was violated at chain positions {}",
                positions.join(", ")
            )
        }
    }
}

/// A plain-language phrase for an honest-core verdict.
fn verdict_phrase(verdict: &Verdict) -> String {
    match verdict {
        Verdict::Accept => "accepted".to_string(),
        Verdict::Refuse { why, cert } => match cert {
            None => format!("refused ({})", why.code()),
            Some(cert) => {
                let rule = match cert.rule {
                    None => String::new(),
                    Some(rule) => format!(" rule {rule}"),
                };
                format!(
                    "refused ({}; cert {}/{} {}/{}{})",
                    why.code(),
                    cert.kind,
                    cert.unit,
                    cert.bound.num(),
                    cert.bound.den(),
                    rule
                )
            }
        },
        Verdict::Inconclusive => "inconclusive".to_string(),
        Verdict::CouldNotLook => "could not look".to_string(),
    }
}
