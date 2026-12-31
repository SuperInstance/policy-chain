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

use constraint_gate::Proposal;
use honest_core::{Cert, Digest, Value, Verdict};
use receipt_ledger::{digest_hex, payload_sha256, Ledger, PushError, Receipt};

use crate::governance::{
    encode_dissent_payload, encode_verdict_payload, DissentResolution, GovernanceDecision,
    GovernanceDissent, DECISION_ACTION_KIND, DISSENT_ACTION_KIND,
};
use crate::policy::{Policy, PolicyError};
use crate::rule::PolicyRule;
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
    /// This stage ships no resolution mechanism, so every contest stands
    /// unresolved until the contest is settled. A decision that is still
    /// contested is not certified: otherwise governance could launder a
    /// contested ruling by certifying around it.
    UnresolvedDissent {
        /// The chain position of the contested decision.
        decision_seq: u64,
        /// The chain position of the contest.
        dissent_seq: u64,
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

/// A policy engine: a rule set, a chain, and the governance records written
/// on that chain.
#[derive(Clone, Debug)]
pub struct PolicyEngine {
    policy: Policy,
    ledger: Ledger,
    decisions: Vec<GovernanceDecision>,
    dissents: Vec<GovernanceDissent>,
}

impl PolicyEngine {
    /// An engine over the given rules, on a fresh chain.
    pub fn new(actor: &'static str, rules: Vec<PolicyRule>) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: Policy::new(actor, rules)?,
            ledger: Ledger::new(),
            decisions: Vec::new(),
            dissents: Vec::new(),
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
        })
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

    /// The contest of one decision, if it was contested.
    pub fn dissent_for(&self, decision_seq: u64) -> Option<&GovernanceDissent> {
        self.dissents
            .iter()
            .find(|d| d.decision_seq == decision_seq)
    }

    /// Fold the chain against the rule set.
    pub fn evaluate(&self) -> SequenceVerdict {
        self.policy.evaluate(&self.ledger)
    }

    /// Ask what the chain would become if `proposal` were appended.
    pub fn check_proposal(&self, proposal: &Proposal) -> SequenceVerdict {
        self.policy.check_proposal(&self.ledger, proposal)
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

    /// Certify the chain.
    ///
    /// A chain is certified only when nothing stands against it: no rule is
    /// violated, no forbidden prefix has landed, every governance record on
    /// the chain was written by this engine, and no contest is outstanding.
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
        if let Some(dissent) = self.dissents.first() {
            return Err(CertificationFault::UnresolvedDissent {
                decision_seq: dissent.decision_seq,
                dissent_seq: dissent.seq,
            });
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
    /// governance rulings and contests spelled out.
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
                out.push_str(&format!(
                    "#{seq} governance dissent by {} contesting decision #{}: \"{}\" - unresolved; the decision stands and the contest remains on the record; payload digest {}; chain head {}\n",
                    dissent.contestant,
                    dissent.decision_seq,
                    dissent.reason,
                    digest_hex(&dissent.payload_digest),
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
