use super::dnd::apply_dnd;
use super::*;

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
                    Some(rule.rule_key.clone()),
                    "matched push rule",
                );
            }
            RuleMatch::UnresolvedClient => {
                let mut decision = NotificationDecision::dont_notify(
                    "client-side rule unresolved in E2EE context",
                );
                decision.matched_rule_key = Some(rule.rule_key.clone());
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
    matched_rule_key: Option<String>,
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
        matched_rule_key,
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

pub(super) fn directed_event(ctx: &NotificationEvalContext) -> bool {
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

pub(super) fn glob_match(pattern: &str, value: &str) -> bool {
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
