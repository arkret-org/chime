//! Client-side evaluation of actor-private push rules and DND schedules.

use arkret_push::push_rule_core::{
    self, EventContext as PushRuleEventContext, ShouldNotify as PushRuleDecision, WatchLevel,
};
use arkret_push::{
    DndDocument, DndSettings, PushCondition, PushRule, PushRuleAction, PushRulesConfiguration,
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
    pub strand_track: Option<String>,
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
    pub matched_rule_id: Option<String>,
    pub actions: Vec<String>,
    pub muted_short_circuit: bool,
    pub watch_suppressed: bool,
    pub dnd_suppressed: bool,
    pub unresolved_client_evaluation: bool,
    pub blind_wakeup_required: bool,
    pub reason: String,
}

impl NotificationDecision {
    fn dont_notify(reason: impl Into<String>) -> Self {
        Self {
            should_notify: false,
            highlight: false,
            sound: NotificationSound::None,
            matched_rule_id: None,
            actions: Vec::new(),
            muted_short_circuit: false,
            watch_suppressed: false,
            dnd_suppressed: false,
            unresolved_client_evaluation: false,
            blind_wakeup_required: false,
            reason: reason.into(),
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

/// Replace the holder's last valid schedule only after validating the full
/// decrypted document. The caller keeps the previous value on decryption failure.
pub fn apply_dnd_update(
    current: &mut Option<DndSettings>,
    value: &Value,
) -> Result<(), DndSettingsRejection> {
    let next = parse_dnd_settings(value)?;
    *current = Some(next);
    Ok(())
}

pub fn parse_dnd_settings(value: &Value) -> Result<DndSettings, DndSettingsRejection> {
    let document: DndDocument =
        serde_json::from_value(value.clone()).map_err(|error| DndSettingsRejection {
            reason: error.to_string(),
        })?;
    validate_dnd_settings(&document.dnd)?;
    Ok(document.dnd)
}

fn validate_dnd_settings(settings: &DndSettings) -> Result<(), DndSettingsRejection> {
    let schedule = &settings.schedule;
    let valid_zone_shape = schedule.timezone.len() <= 64
        && schedule
            .timezone
            .split_once('/')
            .is_some_and(|(area, location)| {
                [area, location].into_iter().all(|part| {
                    part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._+/-".contains(&b))
                })
            });
    if !valid_zone_shape
        || arkret_canonical::timezone::IanaTimeZone::parse(&schedule.timezone).is_none()
    {
        return Err(dnd_rejection(
            "schedule.timezone must be a canonical IANA timezone",
        ));
    }
    if schedule.tzdb_version != DND_TZDB_VERSION {
        return Err(dnd_rejection(format!(
            "schedule.tzdb_version must be {DND_TZDB_VERSION}"
        )));
    }
    if schedule.all_day && !schedule.periods.is_empty() {
        return Err(dnd_rejection(
            "schedule.periods must be empty when schedule.all_day is true",
        ));
    }
    if schedule.periods.len() > 32 {
        return Err(dnd_rejection("schedule.periods exceeds the v1 limit of 32"));
    }

    let mut occupied = [false; 24 * 60];
    let mut previous_start = None;
    let mut parsed_periods = Vec::with_capacity(schedule.periods.len());
    for period in &schedule.periods {
        let start = parse_hhmm(&period.start)
            .ok_or_else(|| dnd_rejection("period.start must be canonical HH:MM"))?;
        let end = parse_hhmm(&period.end)
            .ok_or_else(|| dnd_rejection("period.end must be canonical HH:MM"))?;
        if start == end {
            return Err(dnd_rejection(
                "period start and end must differ; use schedule.all_day for all-day DND",
            ));
        }
        if previous_start.is_some_and(|previous| previous >= start) {
            return Err(dnd_rejection(
                "schedule.periods must be sorted by strictly increasing start time",
            ));
        }
        previous_start = Some(start);

        for minute in period_minutes(start, end) {
            if occupied[minute as usize] {
                return Err(dnd_rejection("schedule.periods must not overlap"));
            }
            occupied[minute as usize] = true;
        }
        parsed_periods.push((start, end));
    }

    for (index, (start, end)) in parsed_periods.iter().enumerate() {
        if parsed_periods
            .iter()
            .enumerate()
            .any(|(other_index, (other_start, other_end))| {
                index != other_index && (end == other_start || start == other_end)
            })
        {
            return Err(dnd_rejection(
                "adjacent schedule periods must be merged by the producer",
            ));
        }
    }

    if settings.exceptions.len() > 64 {
        return Err(dnd_rejection("exceptions must contain at most 64 entries"));
    }
    let mut previous_exception: Option<&str> = None;
    for exception in &settings.exceptions {
        if exception.is_empty() || exception.chars().count() > 128 {
            return Err(dnd_rejection(
                "exceptions entries must contain 1 to 128 characters",
            ));
        }
        if previous_exception.is_some_and(|previous| previous >= exception.as_str()) {
            return Err(dnd_rejection(
                "exceptions must be sorted and contain no duplicates",
            ));
        }
        previous_exception = Some(exception);
    }
    Ok(())
}

fn dnd_rejection(reason: impl Into<String>) -> DndSettingsRejection {
    DndSettingsRejection {
        reason: reason.into(),
    }
}

fn period_minutes(start: u16, end: u16) -> impl Iterator<Item = u16> {
    (0..24 * 60).filter(move |minute| {
        if start < end {
            (start..end).contains(minute)
        } else {
            *minute >= start || *minute < end
        }
    })
}

pub fn evaluate_notification(
    rules: Option<&PushRulesConfiguration>,
    dnd: Option<&DndSettings>,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    // Only a mute vetoes an explicit client rule. All other watch levels
    // supply context for watch_state and the built-in policy.
    if effective_watch_level(ctx) == Some(WatchLevel::Muted) {
        let mut decision = NotificationDecision::dont_notify("watch muted");
        decision.watch_suppressed = true;
        decision.muted_short_circuit = true;
        return decision;
    }
    let decision = match rules {
        Some(config) => evaluate_rule_chain(config, ctx),
        None => evaluate_default_watch(ctx).unwrap_or_else(|| default_decision(ctx)),
    };
    apply_dnd(decision, dnd, ctx)
}

fn evaluate_rule_chain(
    config: &PushRulesConfiguration,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    for rule in config.rules.iter().filter(|rule| rule.enabled) {
        match rule_matches(rule, ctx) {
            RuleMatch::Matched => {
                return decision_from_actions(
                    rule.actions.clone(),
                    Some(rule.rule_id.clone()),
                    "matched push rule",
                );
            }
            RuleMatch::UnresolvedClient => {
                let mut decision = NotificationDecision::dont_notify(
                    "client-side rule unresolved in E2EE context",
                );
                decision.matched_rule_id = Some(rule.rule_id.clone());
                decision.unresolved_client_evaluation = true;
                decision.blind_wakeup_required = true;
                return decision;
            }
            RuleMatch::NoMatch => {}
        }
    }
    NotificationDecision::dont_notify("no push rule matched")
}

fn default_decision(ctx: &NotificationEvalContext) -> NotificationDecision {
    let mut actions = vec![PushRuleAction::Notify];
    if directed_event(ctx) {
        actions.push(PushRuleAction::Highlight);
    }
    decision_from_actions(actions, None, "default notification policy")
}

fn decision_from_actions(
    actions: Vec<PushRuleAction>,
    matched_rule_id: Option<String>,
    reason: impl Into<String>,
) -> NotificationDecision {
    let dont_notify = actions.contains(&PushRuleAction::DontNotify);
    let notify = actions.contains(&PushRuleAction::Notify) && !dont_notify;
    let sound = if !notify {
        NotificationSound::None
    } else if actions.contains(&PushRuleAction::SoundCritical) {
        NotificationSound::Critical
    } else if actions.contains(&PushRuleAction::SoundDefault) {
        NotificationSound::Default
    } else {
        NotificationSound::None
    };
    NotificationDecision {
        should_notify: notify,
        highlight: notify && actions.contains(&PushRuleAction::Highlight),
        sound,
        matched_rule_id,
        actions: actions
            .into_iter()
            .map(|action| action.as_str().to_owned())
            .collect(),
        muted_short_circuit: false,
        watch_suppressed: false,
        dnd_suppressed: false,
        unresolved_client_evaluation: false,
        blind_wakeup_required: false,
        reason: reason.into(),
    }
}

fn apply_dnd(
    mut decision: NotificationDecision,
    dnd: Option<&DndSettings>,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    if !decision.should_notify {
        return decision;
    }
    let Some(dnd) = dnd else {
        return decision;
    };
    if !dnd.enabled
        || !dnd_active(
            dnd,
            schedule_minute_at(
                &dnd.schedule.timezone,
                ctx.now.unwrap_or_else(arkret_canonical::Timestamp::now),
            ),
        )
    {
        return decision;
    }
    if decision
        .matched_rule_id
        .as_ref()
        .is_some_and(|rule_id| dnd.exceptions.iter().any(|exception| exception == rule_id))
    {
        return decision;
    }
    decision.should_notify = false;
    decision.sound = NotificationSound::None;
    decision.highlight = false;
    decision.actions = vec![PushRuleAction::DontNotify.as_str().to_owned()];
    decision.dnd_suppressed = true;
    decision.reason = "suppressed by dnd schedule".to_owned();
    decision
}

fn effective_watch_level(ctx: &NotificationEvalContext) -> Option<WatchLevel> {
    if ctx.is_sidecar {
        return None;
    }
    ctx.watch_level.or(ctx.realm_watch_level)
}

fn evaluate_default_watch(ctx: &NotificationEvalContext) -> Option<NotificationDecision> {
    let level = effective_watch_level(ctx)?;
    let core_ctx = PushRuleEventContext {
        mentions_actor: ctx.mentions_actor.unwrap_or(false),
        assigned_to_actor: ctx.assigned_to_actor || ctx.schedule_target,
        reply_to_self: ctx.reply_to_self,
        participating_thread_update: ctx.participating_thread_update,
        is_e2ee: ctx.is_e2ee,
        local_decrypted: ctx.local_decrypted,
    };
    let (decision, _) = push_rule_core::evaluate_watch_level(level, &core_ctx);
    match decision {
        PushRuleDecision::Notify => None,
        PushRuleDecision::DontNotify => {
            let mut decision = NotificationDecision::dont_notify("watch level suppressed event");
            decision.watch_suppressed = true;
            Some(decision)
        }
        PushRuleDecision::BlindWakeup => {
            let mut decision = NotificationDecision::dont_notify(
                "client-side watch evaluation unresolved in E2EE context",
            );
            decision.unresolved_client_evaluation = true;
            decision.blind_wakeup_required = true;
            Some(decision)
        }
    }
}

fn directed_event(ctx: &NotificationEvalContext) -> bool {
    ctx.mentions_actor.unwrap_or(false) || ctx.assigned_to_actor || ctx.schedule_target
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleMatch {
    Matched,
    NoMatch,
    UnresolvedClient,
}

fn rule_matches(rule: &PushRule, ctx: &NotificationEvalContext) -> RuleMatch {
    // `parse_push_rules` rejects every non-client locus, so `client` is the only
    // reachable value here. Keep the branch closed rather than implicitly
    // accepting an unknown locus: a rule the actor did not ask to be evaluated
    // locally must never be applied to local state.
    if rule.evaluation_locus != "client" {
        return RuleMatch::NoMatch;
    }
    if ctx.is_e2ee && !ctx.local_decrypted {
        return RuleMatch::UnresolvedClient;
    }
    let mut unresolved = false;
    for condition in &rule.conditions {
        match condition_matches(condition, ctx) {
            ConditionResult::Matched => {}
            ConditionResult::NoMatch => return RuleMatch::NoMatch,
            ConditionResult::UnresolvedClient => unresolved = true,
        }
    }
    if unresolved {
        RuleMatch::UnresolvedClient
    } else {
        RuleMatch::Matched
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConditionResult {
    Matched,
    NoMatch,
    UnresolvedClient,
}

fn condition_matches(condition: &PushCondition, ctx: &NotificationEvalContext) -> ConditionResult {
    match condition {
        PushCondition::FieldMatch { field, pattern } if field == "actor_id" => bool_result(
            ctx.sender_actor_id
                .as_ref()
                .and_then(|actor| actor.canonical_key().ok())
                .is_some_and(|key| glob_match(pattern, &key)),
        ),
        PushCondition::FieldMatch { field, pattern } => {
            bool_result(context_field(ctx, field).is_some_and(|value| glob_match(pattern, value)))
        }
        PushCondition::ContainsKeyword { keywords } => {
            if !matches!(
                ctx.event_kind.as_str(),
                "ak.message.create" | "ak.message.revise"
            ) {
                return ConditionResult::NoMatch;
            }
            if ctx.is_e2ee && !ctx.local_decrypted {
                return ConditionResult::UnresolvedClient;
            }
            bool_result(
                ctx.body
                    .as_deref()
                    .is_some_and(|body| arkret_push::contains_keyword(body, keywords)),
            )
        }
        PushCondition::MentionsActor {} => match ctx.mentions_actor {
            Some(value) => bool_result(value),
            None if ctx.is_e2ee && !ctx.local_decrypted => ConditionResult::UnresolvedClient,
            None => ConditionResult::NoMatch,
        },
        PushCondition::IsDirectMessage {} => bool_result(ctx.is_direct_message == Some(true)),
        PushCondition::MemberCount { pattern } => {
            bool_result(ctx.member_count.is_some_and(|count| match count {
                DisclosedMemberCount::Exact(n) => pattern.matches(n),
                DisclosedMemberCount::Bucket { lower, upper } => {
                    pattern.matches_bucket(lower, upper) == Ok(true)
                }
            }))
        }
        PushCondition::StrandTrack { pattern } => bool_result(
            context_field(ctx, "strand_track").is_some_and(|track| glob_match(pattern, track)),
        ),
        PushCondition::WatchState { pattern } => bool_result(
            effective_watch_level(ctx).is_some_and(|level| pattern.matches(level.as_wire())),
        ),
    }
}

fn bool_result(value: bool) -> ConditionResult {
    if value {
        ConditionResult::Matched
    } else {
        ConditionResult::NoMatch
    }
}

fn context_field<'a>(ctx: &'a NotificationEvalContext, field: &str) -> Option<&'a str> {
    match field {
        "scope_ref.realm_id" => match &ctx.scope_ref {
            Some(ScopeRef::Realm { realm_id }) => Some(realm_id.as_str()),
            _ => None,
        },
        "strand_track" | "strand_id" if ctx.is_sidecar => None,
        "kind" => Some(ctx.event_kind.as_str()),
        "notification_kind" => Some(ctx.notification_kind.as_str()),
        "strand_id" => ctx.strand_id.as_ref().map(StrandId::as_str),
        "strand_track" => ctx.strand_track.as_deref(),
        "priority" => ctx.priority.as_deref(),
        "watch_state" => effective_watch_level(ctx).map(WatchLevel::as_wire),
        _ => None,
    }
}

fn glob_match(pattern: &str, value: &str) -> bool {
    let mut parts = pattern.split('*');
    let prefix = parts.next().unwrap_or_default();
    let Some(suffix) = parts.next_back() else {
        return pattern == value;
    };
    let Some(mut rest) = value
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
    else {
        return false;
    };
    for literal in parts.filter(|part| !part.is_empty()) {
        let Some((_, after)) = rest.split_once(literal) else {
            return false;
        };
        rest = after;
    }
    true
}

fn dnd_active(dnd: &DndSettings, local_minute: Option<u16>) -> bool {
    if dnd.schedule.all_day {
        return true;
    }
    let Some(minute) = local_minute else {
        return false;
    };
    dnd.schedule.periods.iter().any(|period| {
        let (Some(start), Some(end)) = (parse_hhmm(&period.start), parse_hhmm(&period.end)) else {
            return false;
        };
        start != end
            && if start < end {
                (start..end).contains(&minute)
            } else {
                minute >= start || minute < end
            }
    })
}

fn parse_hhmm(value: &str) -> Option<u16> {
    let bytes = value.as_bytes();
    if bytes.len() != 5
        || bytes[2] != b':'
        || !bytes[..2].iter().all(u8::is_ascii_digit)
        || !bytes[3..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let (hour, minute) = value.split_once(':')?;
    let (hour, minute) = (hour.parse::<u16>().ok()?, minute.parse::<u16>().ok()?);
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}

fn schedule_minute_at(timezone: &str, instant: arkret_canonical::Timestamp) -> Option<u16> {
    let timezone = arkret_canonical::timezone::IanaTimeZone::parse(timezone)?;
    let now = timezone.local_datetime(instant)?;
    Some((now.hour() as u16) * 60 + now.minute() as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_rules_use_the_verified_scope_even_in_a_shared_strand_view() {
        let private_realm =
            RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI".to_owned())
                .unwrap();
        let project_realm =
            RealmId::new("ak:realm:ASIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi".to_owned())
                .unwrap();
        let rules = parse_push_rules(&serde_json::json!({"rules":[
            {"rule_id":"project","kind":"override","enabled":true,"evaluation_locus":"client",
             "conditions":[{"kind":"strand_track","pattern":"discussion"}],"actions":["dont_notify"]},
            {"rule_id":"private","kind":"content","enabled":true,"evaluation_locus":"client",
             "conditions":[{"kind":"field_match","field":"scope_ref.realm_id","pattern":private_realm.as_str()}],
             "actions":["notify"]}
        ]})).unwrap();
        let mut ctx = NotificationEvalContext {
            scope_ref: Some(ScopeRef::realm(private_realm)),
            is_sidecar: true,
            strand_track: Some("discussion".into()),
            realm_watch_level: Some(WatchLevel::Muted),
            is_e2ee: true,
            local_decrypted: true,
            ..Default::default()
        };
        let private = evaluate_notification(Some(&rules), None, &ctx);
        assert!(private.should_notify);
        assert_eq!(private.matched_rule_id.as_deref(), Some("private"));
        ctx.scope_ref = Some(ScopeRef::realm(project_realm));
        ctx.is_sidecar = false;
        ctx.realm_watch_level = None;
        assert_eq!(
            evaluate_notification(Some(&rules), None, &ctx)
                .matched_rule_id
                .as_deref(),
            Some("project")
        );
    }

    #[test]
    fn glob_reserves_the_anchored_suffix_after_repeated_matches() {
        assert!(glob_match("*end", "end-again-end"));
        assert!(glob_match("a**b*c", "abcabc"));
        assert!(glob_match("**", ""));
        assert!(!glob_match("abc*bc", "abc"));
        assert!(!glob_match("*b*c", "cb"));
    }

    #[test]
    fn first_matching_rule_wins() {
        let test_realm = RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI")
            .expect("valid test realm id");
        let rules = parse_push_rules(&serde_json::json!({
            "rules": [
                {
                    "rule_id": "override.mute",
                    "kind": "override",
                    "enabled": true,
                    "evaluation_locus": "client",
                    "conditions": [{"kind": "field_match", "field": "scope_ref.realm_id", "pattern": test_realm.as_str()}],
                    "actions": ["dont_notify"]
                },
                {
                    "rule_id": "underride.all",
                    "kind": "underride",
                    "enabled": true,
                    "evaluation_locus": "client",
                    "conditions": [],
                    "actions": ["notify"]
                }
            ]
        }))
        .expect("rules");
        let decision = evaluate_notification(
            Some(&rules),
            None,
            &NotificationEvalContext {
                scope_ref: Some(ScopeRef::realm(test_realm)),
                ..Default::default()
            },
        );
        assert!(!decision.should_notify);
        assert_eq!(decision.matched_rule_id.as_deref(), Some("override.mute"));
    }

    #[test]
    fn first_enabled_match_uses_document_order_within_kind() {
        let rules = parse_push_rules(&serde_json::json!({
            "rules": [
                {
                    "rule_id": "override.all",
                    "kind": "override",
                    "enabled": true,
                    "evaluation_locus": "client",
                    "conditions": [],
                    "actions": ["notify"]
                },
                {
                    "rule_id": "override.mute",
                    "kind": "override",
                    "enabled": true,
                    "evaluation_locus": "client",
                    "conditions": [],
                    "actions": ["dont_notify"]
                }
            ]
        }))
        .expect("rules");

        let decision =
            evaluate_notification(Some(&rules), None, &NotificationEvalContext::default());

        assert!(decision.should_notify);
        assert_eq!(decision.matched_rule_id.as_deref(), Some("override.all"));
    }

    #[test]
    fn explicit_rules_take_precedence_over_non_muted_defaults() {
        let rules = parse_push_rules(&serde_json::json!({"rules":[
            {"rule_id":"alert","kind":"content","enabled":true,"evaluation_locus":"client",
             "conditions":[{"kind":"contains_keyword","keywords":["urgent","紧急","P0"]}],"actions":["notify"]}
        ]})).unwrap();
        let mut ctx = NotificationEvalContext {
            watch_level: Some(WatchLevel::MentionsOnly),
            is_e2ee: true,
            local_decrypted: true,
            body: Some("P0 incident".into()),
            event_kind: "ak.message.create".into(),
            ..Default::default()
        };
        assert!(evaluate_notification(Some(&rules), None, &ctx).should_notify);
        ctx.watch_level = Some(WatchLevel::Muted);
        assert!(evaluate_notification(Some(&rules), None, &ctx).muted_short_circuit);
        ctx.watch_level = Some(WatchLevel::All);
        let empty = parse_push_rules(&serde_json::json!({"rules":[]})).unwrap();
        assert!(!evaluate_notification(Some(&empty), None, &ctx).should_notify);
        assert!(evaluate_notification(None, None, &ctx).should_notify);
    }

    #[test]
    fn malformed_precedes_server_and_equal_tiers_keep_first_match() {
        let mut doc = serde_json::json!({"rules":[
            {"rule_id":"first","kind":"content","enabled":true,"evaluation_locus":"client",
             "conditions":[{"kind":"contains_keyword","keywords":["Straße"]}],"actions":["dont_notify"]},
            {"rule_id":"second","kind":"content","enabled":true,"evaluation_locus":"client",
             "conditions":[],"actions":["notify"]}
        ]});
        let context = NotificationEvalContext {
            event_kind: "ak.message.revise".into(),
            body: Some("STRASSE".into()),
            ..Default::default()
        };
        let rules = parse_push_rules(&doc).unwrap();
        let decision = evaluate_notification(Some(&rules), None, &context);
        assert_eq!(decision.matched_rule_id.as_deref(), Some("first"));
        assert!(!decision.should_notify);
        doc["rules"][0]["evaluation_locus"] = serde_json::json!("server");
        doc["rules"][1]["kind"] = serde_json::json!("override");
        assert_eq!(
            parse_push_rules(&doc).unwrap_err().wire_code(),
            "schema_violation"
        );
    }

    #[test]
    fn count_thresholds_use_authorized_disclosures() {
        let doc = serde_json::json!({"rules":[
            {"rule_id":"small","kind":"content","enabled":true,"evaluation_locus":"client",
             "conditions":[{"kind":"member_count","pattern":{"op":"lte","value":10}}],"actions":["notify"]}
        ]});
        let config = parse_push_rules_for_buckets(&doc, &[(1, Some(10)), (11, None)]).unwrap();
        let mut ctx = NotificationEvalContext::default();
        assert!(!evaluate_notification(Some(&config), None, &ctx).should_notify);
        ctx.member_count = Some(DisclosedMemberCount::Bucket {
            lower: 1,
            upper: Some(10),
        });
        assert!(evaluate_notification(Some(&config), None, &ctx).should_notify);
        ctx.member_count = Some(DisclosedMemberCount::Exact(u64::from(u32::MAX) + 1));
        assert!(!evaluate_notification(Some(&config), None, &ctx).should_notify);
        assert_eq!(
            parse_push_rules_for_buckets(&doc, &[(1, None)])
                .unwrap_err()
                .wire_code(),
            "param_invalid"
        );
    }

    #[test]
    fn unresolved_e2ee_client_rule_requires_blind_wakeup() {
        let rules = parse_push_rules(&serde_json::json!({
            "rules": [{
                "rule_id": "mention",
                "kind": "underride",
                "enabled": true,
                "evaluation_locus": "client",
                "conditions": [{"kind": "mentions_actor"}],
                "actions": ["notify"]
            }]
        }))
        .expect("rules");
        let decision = evaluate_notification(
            Some(&rules),
            None,
            &NotificationEvalContext {
                is_e2ee: true,
                ..Default::default()
            },
        );
        assert!(decision.blind_wakeup_required);
        assert!(!decision.should_notify);
    }

    #[test]
    fn server_locus_user_rule_is_rejected_as_unsupported_feature() {
        let rejection = parse_push_rules(&serde_json::json!({
            "rules": [{
                "rule_id": "override.mute",
                "kind": "override",
                "enabled": true,
                "evaluation_locus": "server",
                "conditions": [{"kind": "field_match", "field": "scope_ref.realm_id", "pattern": "r1"}],
                "actions": ["dont_notify"]
            }]
        }))
        .expect_err("v1 must not accept a server-evaluated user push rule");
        assert_eq!(rejection.wire_code(), "unsupported_feature");
        assert!(
            matches!(rejection, PushRulesRejection::UnsupportedFeature { .. }),
            "a v-next locus is unsupported_feature, not a malformed document"
        );
    }

    #[test]
    fn malformed_rules_are_not_reported_as_unsupported_feature() {
        let rejection = parse_push_rules(&serde_json::json!({ "rules": "not-an-array" }))
            .expect_err("a non-array rules member does not parse");
        assert_eq!(rejection.wire_code(), "schema_violation");
    }

    fn dnd_document(periods: Value) -> Value {
        serde_json::json!({
            "dnd": {
                "enabled": true,
                "schedule": {
                    "timezone": "Asia/Shanghai",
                    "tzdb_version": DND_TZDB_VERSION,
                    "all_day": false,
                    "periods": periods
                },
                "exceptions": ["override.priority"]
            }
        })
    }

    #[test]
    fn dnd_update_commits_only_an_entire_valid_document() {
        let mut current = None;
        let invalid = dnd_document(serde_json::json!([{"start":"09:00","end":"09:00"}]));
        assert!(apply_dnd_update(&mut current, &invalid).is_err());
        assert!(current.is_none());
        let valid = dnd_document(serde_json::json!([{"start":"09:00","end":"11:00"}]));
        apply_dnd_update(&mut current, &valid).unwrap();
        assert!(apply_dnd_update(&mut current, &invalid).is_err());
        assert_eq!(current, Some(parse_dnd_settings(&valid).unwrap()));
    }

    #[test]
    fn only_the_first_matching_rule_can_bypass_dnd() {
        let dnd = parse_dnd_settings(&dnd_document(serde_json::json!([
            {"start":"08:00", "end":"09:00"}
        ])))
        .unwrap();
        let mut rules = parse_push_rules(&serde_json::json!({"rules":[
            {"rule_id":"override.other","kind":"override","enabled":true,
             "evaluation_locus":"client","conditions":[{"kind":"mentions_actor"}],
             "actions":["notify","highlight","sound_default"]},
            {"rule_id":"override.priority","kind":"override","enabled":true,
             "evaluation_locus":"client","conditions":[{"kind":"mentions_actor"}],
             "actions":["notify"]}
        ]}))
        .unwrap();
        for priority in [
            None,
            Some("critical"),
            Some("high"),
            Some("urgent"),
            Some("HIGH"),
        ] {
            let ctx = NotificationEvalContext {
                priority: priority.map(str::to_owned),
                mentions_actor: Some(true),
                now: Some("2026-01-01T00:00:00Z".parse().unwrap()),
                ..Default::default()
            };
            for config in [None, Some(&rules)] {
                let result = evaluate_notification(config, Some(&dnd), &ctx);
                assert!(result.dnd_suppressed && !result.should_notify && !result.highlight);
                assert_eq!(result.sound, NotificationSound::None);
                assert_eq!(result.actions, ["dont_notify"]);
            }
        }
        let mut ctx = NotificationEvalContext {
            mentions_actor: Some(true),
            now: Some("2026-01-01T01:00:00Z".parse().unwrap()),
            ..Default::default()
        };
        assert!(evaluate_notification(Some(&rules), Some(&dnd), &ctx).highlight);
        ctx.now = Some("2026-01-01T00:00:00Z".parse().unwrap());
        rules.rules[0].enabled = false;
        assert!(evaluate_notification(Some(&rules), Some(&dnd), &ctx).should_notify);
        rules.rules[1].actions = vec![PushRuleAction::DontNotify];
        assert!(!evaluate_notification(Some(&rules), Some(&dnd), &ctx).should_notify);
    }

    #[test]
    fn dnd_uses_the_v1_timezone_database_across_gaps_and_folds() {
        assert_eq!(DND_TZDB_VERSION, "2025b");
        let mut doc = dnd_document(serde_json::json!([
            {"start":"01:15","end":"01:45"},
            {"start":"02:00","end":"03:00"}
        ]));
        doc["dnd"]["schedule"]["timezone"] = "America/New_York".into();
        let dnd = parse_dnd_settings(&doc).unwrap();
        for (instant, minute, active) in [
            ("2025-03-09T06:59:00Z", 119, false),
            ("2025-03-09T07:00:00Z", 180, false),
            ("2025-11-02T05:30:00Z", 90, true),
            ("2025-11-02T06:30:00Z", 90, true),
        ] {
            let local = schedule_minute_at(&dnd.schedule.timezone, instant.parse().unwrap());
            assert_eq!(local, Some(minute));
            assert_eq!(dnd_active(&dnd, local), active);
        }
    }

    #[test]
    fn dnd_periods_use_half_open_and_cross_midnight_semantics() {
        let dnd = parse_dnd_settings(&dnd_document(serde_json::json!([
            {"start": "22:00", "end": "08:00"}
        ])))
        .expect("canonical DND document");

        assert!(!dnd_active(&dnd, Some(8 * 60)));
        assert!(dnd_active(&dnd, Some(22 * 60)));
        assert!(dnd_active(&dnd, Some(23 * 60 + 59)));
        assert!(dnd_active(&dnd, Some(0)));
        assert!(dnd_active(&dnd, Some(7 * 60 + 59)));
    }

    #[test]
    fn dnd_exception_limit_matches_the_document_schema() {
        let mut doc = dnd_document(serde_json::json!([]));
        let rules: Vec<_> = (0..64).map(|n| format!("rule-{n:02}")).collect();
        doc["dnd"]["exceptions"] = serde_json::json!(rules);
        assert!(parse_dnd_settings(&doc).is_ok());
        doc["dnd"]["exceptions"]
            .as_array_mut()
            .unwrap()
            .push("rule-64".into());
        assert!(parse_dnd_settings(&doc).is_err());
    }

    #[test]
    fn dnd_requires_closed_canonical_document_and_current_tzdb() {
        let direct_inner = dnd_document(serde_json::json!([]))["dnd"].clone();
        assert!(parse_dnd_settings(&direct_inner).is_err());

        let mut invalid_timezone = dnd_document(serde_json::json!([]));
        invalid_timezone["dnd"]["schedule"]["timezone"] = serde_json::json!("local");
        assert!(parse_dnd_settings(&invalid_timezone).is_err());

        let mut invalid_tzdb = dnd_document(serde_json::json!([]));
        invalid_tzdb["dnd"]["schedule"]["tzdb_version"] = serde_json::json!("future");
        assert!(parse_dnd_settings(&invalid_tzdb).is_err());

        let mut unknown_field = dnd_document(serde_json::json!([]));
        unknown_field["dnd"]["unknown_mode"] = serde_json::json!(true);
        assert!(parse_dnd_settings(&unknown_field).is_err());
    }

    #[test]
    fn dnd_rejects_ambiguous_or_noncanonical_period_sets() {
        for periods in [
            serde_json::json!([{"start": "08:00", "end": "08:00"}]),
            serde_json::json!([{"start": "8:00", "end": "09:00"}]),
            serde_json::json!([
                {"start": "08:00", "end": "10:00"},
                {"start": "09:00", "end": "11:00"}
            ]),
            serde_json::json!([
                {"start": "08:00", "end": "10:00"},
                {"start": "10:00", "end": "11:00"}
            ]),
            serde_json::json!([
                {"start": "12:00", "end": "13:00"},
                {"start": "08:00", "end": "09:00"}
            ]),
        ] {
            assert!(parse_dnd_settings(&dnd_document(periods)).is_err());
        }
    }

    #[test]
    fn dnd_all_day_is_explicit_and_cannot_mix_with_periods() {
        let mut all_day = dnd_document(serde_json::json!([]));
        all_day["dnd"]["schedule"]["all_day"] = serde_json::json!(true);
        let settings = parse_dnd_settings(&all_day).expect("all-day DND");
        assert!(dnd_active(&settings, Some(12 * 60)));

        all_day["dnd"]["schedule"]["periods"] =
            serde_json::json!([{"start": "08:00", "end": "09:00"}]);
        assert!(parse_dnd_settings(&all_day).is_err());
    }

    /// The coarse server-side watch gate and user rule evaluation are separate
    /// truths. When a rule set is rejected, its outcome must not be attributed
    /// to a user rule: `matched_rule_id` stays `None` and the decision reports
    /// the built-in policy, so an operator cannot read a suppression as "the
    /// actor's rule fired".
    #[test]
    fn rejected_rules_do_not_borrow_authority_from_the_coarse_watch_gate() {
        let document = serde_json::json!({
            "rules": [{
                "rule_id": "override.mute",
                "kind": "override",
                "enabled": true,
                "evaluation_locus": "server",
                "conditions": [],
                "actions": ["dont_notify"]
            }]
        });
        assert!(parse_push_rules(&document).is_err());

        // With no accepted rule set, evaluation falls back to the built-in
        // policy rather than silently honouring the rejected server rule.
        let test_realm = RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI")
            .expect("valid test realm id");
        let decision = evaluate_notification(
            None,
            None,
            &NotificationEvalContext {
                scope_ref: Some(ScopeRef::realm(test_realm.clone())),
                ..Default::default()
            },
        );
        assert!(decision.should_notify, "built-in default notifies");
        assert_eq!(decision.matched_rule_id, None);
        assert_eq!(decision.reason, "default notification policy");

        // The coarse watch gate still applies on its own authority, and its
        // suppression is likewise not attributed to a user rule.
        let muted = evaluate_notification(
            None,
            None,
            &NotificationEvalContext {
                scope_ref: Some(ScopeRef::realm(test_realm)),
                watch_level: Some(WatchLevel::Muted),
                ..Default::default()
            },
        );
        assert!(!muted.should_notify);
        assert_eq!(muted.matched_rule_id, None);
    }
}
