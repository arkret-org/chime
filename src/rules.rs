//! Client-side evaluation of actor-private push rules and DND schedules.

use arkret_push::push_rule_core::{
    self, EventContext as PushRuleEventContext, ShouldNotify as PushRuleDecision, WatchLevel,
};
use arkret_push::{
    DndDocument, DndSettings, PushCondition, PushRuleAction, PushRulesConfiguration,
};
#[cfg(test)]
use arkret_wire::RealmId;
use arkret_wire::{ActorId, ScopeRef, StrandId};
use serde_json::Value;

pub const DND_TZDB_VERSION: &str = arkret_canonical::timezone::TZDB_VERSION;

/// Only information already disclosed by the authorized roster projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisclosedMemberCount {
    Exact(u64),
    /// Inclusive bounds. An absent upper bound denotes an open-ended bucket.
    Bucket {
        lower: u64,
        upper: Option<u64>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationEvalContext {
    pub event_kind: String,
    pub notification_kind: String,
    /// The verified scope of the original event, independent of the displayed project.
    pub scope_ref: Option<ScopeRef>,
    /// Whether the verified scope is a private Sidecar Realm.
    pub is_sidecar: bool,
    pub strand_id: Option<StrandId>,
    pub strand_tracks: std::collections::BTreeSet<String>,
    pub sender_actor_id: Option<ActorId>,
    pub body: Option<String>,
    pub is_e2ee: bool,
    pub local_decrypted: bool,
    pub mentions_actor: Option<bool>,
    pub assigned_to_actor: bool,
    pub schedule_target: bool,
    pub reply_to_self: bool,
    pub participating_thread_update: bool,
    pub is_direct_message: Option<bool>,
    pub member_count: Option<DisclosedMemberCount>,
    pub priority: Option<String>,
    pub watch_level: Option<WatchLevel>,
    pub realm_watch_level: Option<WatchLevel>,
    /// Evaluation instant. Local time is always resolved using the schedule timezone.
    pub now: Option<arkret_canonical::Timestamp>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotificationSound {
    #[default]
    None,
    Default,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationDecision {
    pub should_notify: bool,
    pub highlight: bool,
    pub sound: NotificationSound,
    pub matched_rule_key: Option<String>,
    pub actions: Vec<PushRuleAction>,
    pub muted_short_circuit: bool,
    pub watch_suppressed: bool,
    pub dnd_suppressed: bool,
    pub unresolved_client_evaluation: bool,
    pub blind_wakeup_required: bool,
    pub reason: &'static str,
}

impl NotificationDecision {
    fn dont_notify(reason: &'static str) -> Self {
        Self {
            should_notify: false,
            highlight: false,
            sound: NotificationSound::None,
            matched_rule_key: None,
            actions: Vec::new(),
            muted_short_circuit: false,
            watch_suppressed: false,
            dnd_suppressed: false,
            unresolved_client_evaluation: false,
            blind_wakeup_required: false,
            reason,
        }
    }
}

/// Why a stored `ak.push_rules` document was not accepted.
///
/// v1 defines client-side evaluation only. A document asking the server to
/// evaluate rule conditions is a registered `unsupported_feature`, which is a
/// different operational fact from a malformed document: the former means a
/// producer wrote a v-next shape, the latter means the account data is corrupt.
/// Collapsing both into `None` hid the distinction and let a rejected rule set
/// look like "no rules configured".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushRulesRejection {
    /// `evaluation_locus` is not `client`. Maps to wire `unsupported_feature`.
    UnsupportedFeature { reason: String },
    /// The document does not parse as an `ak.push_rules` config.
    Malformed { reason: String },
    /// A count predicate cuts across a disclosed roster bucket.
    ParamInvalid { reason: String },
}

/// Why a stored `ak.dnd_schedule` document was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DndSettingsRejection {
    pub reason: String,
}

impl DndSettingsRejection {
    pub const fn wire_code(&self) -> &'static str {
        "schema_violation"
    }
}

impl PushRulesRejection {
    /// The canonical wire error code for this rejection.
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::UnsupportedFeature { .. } => "unsupported_feature",
            Self::Malformed { .. } => "schema_violation",
            Self::ParamInvalid { .. } => "param_invalid",
        }
    }
}

/// Parse an actor-private `ak.push_rules` document.
///
/// Classify server execution only after verifying all other document invariants.
pub fn parse_push_rules(value: &Value) -> Result<PushRulesConfiguration, PushRulesRejection> {
    let mut candidate = value.clone();
    let mut server = false;
    if let Some(rules) = candidate.get_mut("rules").and_then(Value::as_array_mut) {
        for rule in rules {
            if rule.get("evaluation_locus").and_then(Value::as_str) == Some("server") {
                server = true;
                rule["evaluation_locus"] = Value::String("client".into());
            }
        }
    }
    let config = serde_json::from_value(candidate).map_err(|_| PushRulesRejection::Malformed {
        reason: "invalid push rule document".into(),
    })?;
    if server {
        return Err(PushRulesRejection::UnsupportedFeature {
            reason: "v1 push rules require client evaluation".into(),
        });
    }
    Ok(config)
}

/// Validate the entire document against the authorized disclosure grid before
/// storing or replacing rules for a bucketed roster.
pub fn parse_push_rules_for_buckets(
    value: &Value,
    buckets: &[(u64, Option<u64>)],
) -> Result<PushRulesConfiguration, PushRulesRejection> {
    let config = parse_push_rules(value)?;
    config
        .validate_for_buckets(buckets)
        .map_err(|_| PushRulesRejection::ParamInvalid {
            reason: "member_count must align with the disclosed bucket boundaries".into(),
        })?;
    Ok(config)
}

mod dnd;
mod evaluation;

pub use dnd::{apply_dnd_update, parse_dnd_settings};
pub use evaluation::{NotificationEvaluator, evaluate_notification};

#[cfg(test)]
mod tests;
