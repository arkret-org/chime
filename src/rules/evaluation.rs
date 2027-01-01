use std::cell::OnceCell;

use super::dnd::{CompiledDnd, apply_dnd};
use super::*;

pub fn evaluate_notification(
    rules: Option<&PushRulesConfiguration>,
    dnd: Option<&DndSettings>,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    NotificationEvaluator::default().evaluate(rules, dnd, ctx)
}

/// Reuse across a stream of events for one account. Never retains message text.
#[derive(Default)]
pub struct NotificationEvaluator {
    dnd: Option<CompiledDnd>,
    keywords: Vec<Vec<Option<arkret_push::PreparedKeywords>>>,
    #[cfg(test)]
    pub(super) preparations: usize,
}

impl NotificationEvaluator {
    fn update_keywords(&mut self, rules: Option<&PushRulesConfiguration>) {
        let Some(config) = rules else {
            self.keywords.clear();
            return;
        };
        self.keywords.resize_with(config.rules.len(), Vec::new);
        for (row, rule) in self.keywords.iter_mut().zip(&config.rules) {
            if !rule.enabled || rule.evaluation_locus != "client" {
                row.clear();
                continue;
            }
            row.resize_with(rule.conditions.len(), || None);
            for (slot, condition) in row.iter_mut().zip(&rule.conditions) {
                let PushCondition::ContainsKeyword { keywords } = condition else {
                    *slot = None;
                    continue;
                };
                if slot
                    .as_ref()
                    .is_none_or(|prepared| !prepared.is_for(keywords))
                {
                    *slot = Some(arkret_push::PreparedKeywords::new(keywords));
                    #[cfg(test)]
                    {
                        self.preparations += 1;
                    }
                }
            }
        }
    }

    pub fn evaluate(
        &mut self,
        rules: Option<&PushRulesConfiguration>,
        dnd: Option<&DndSettings>,
        ctx: &NotificationEvalContext,
    ) -> NotificationDecision {
        self.update_keywords(rules);
        // Only a mute vetoes an explicit client rule. All other watch levels
        // supply context for watch_state and the built-in policy.
        if effective_watch_level(ctx) == Some(WatchLevel::Muted) {
            let mut decision = NotificationDecision::dont_notify("watch muted");
            decision.watch_suppressed = true;
            decision.muted_short_circuit = true;
            return decision;
        }
        // Push notifications section 4.5 requires the full ordered chain after local decryption.
        // No rule has won yet, even when its envelope fields are available.
        if ctx.is_e2ee && !ctx.local_decrypted {
            let mut decision =
                NotificationDecision::dont_notify("client-side rule unresolved in E2EE context");
            decision.unresolved_client_evaluation = true;
            decision.blind_wakeup_required = true;
            return decision;
        }
        let decision = match rules {
            Some(config) => evaluate_rule_chain(config, &self.keywords, ctx),
            None => evaluate_default_watch(ctx).unwrap_or_else(|| default_decision(ctx)),
        };
        if !decision.should_notify {
            return decision;
        }
        let Some(dnd) = dnd else {
            self.dnd = None;
            return decision;
        };
        if self
            .dnd
            .as_ref()
            .is_none_or(|cached| cached.settings != *dnd)
        {
            self.dnd = CompiledDnd::new(dnd.clone()).ok();
        }
        match self.dnd.as_ref() {
            Some(compiled) => apply_dnd(decision, compiled, ctx),
            None => NotificationDecision::dont_notify("invalid dnd schedule"),
        }
    }
}

fn evaluate_rule_chain(
    config: &PushRulesConfiguration,
    keywords: &[Vec<Option<arkret_push::PreparedKeywords>>],
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    let folded_body = OnceCell::new();
    for (rule, row) in config.rules.iter().zip(keywords) {
        if !rule.enabled || rule.evaluation_locus != "client" {
            continue;
        }
        if rule
            .conditions
            .iter()
            .zip(row)
            .all(|(condition, prepared)| {
                condition_matches(condition, ctx, &folded_body, prepared.as_ref())
            })
        {
            return decision_from_actions(
                rule.actions.clone(),
                Some(rule.rule_key.clone()),
                "matched push rule",
            );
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
    reason: &'static str,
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
        actions,
        muted_short_circuit: false,
        watch_suppressed: false,
        dnd_suppressed: false,
        unresolved_client_evaluation: false,
        blind_wakeup_required: false,
        reason,
    }
}

fn effective_watch_level(ctx: &NotificationEvalContext) -> Option<WatchLevel> {
    if ctx.is_sidecar {
        return None;
    }
    match ctx.watch_level.or(ctx.realm_watch_level) {
        None | Some(WatchLevel::MentionsOnly) if ctx.assigned_to_actor || ctx.schedule_target => {
            Some(WatchLevel::Participating)
        }
        level => level,
    }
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

fn condition_matches(
    condition: &PushCondition,
    ctx: &NotificationEvalContext,
    folded_body: &OnceCell<String>,
    prepared: Option<&arkret_push::PreparedKeywords>,
) -> bool {
    match condition {
        PushCondition::FieldMatch { field, pattern } if field == "actor_id" => ctx
            .sender_actor_id
            .as_ref()
            .and_then(|actor| actor.canonical_key().ok())
            .is_some_and(|key| glob_match(pattern, &key)),
        PushCondition::FieldMatch { field, pattern } if field == "strand_track" => {
            matches_track(ctx, pattern)
        }
        PushCondition::FieldMatch { field, pattern } => {
            context_field(ctx, field).is_some_and(|value| glob_match(pattern, value))
        }
        PushCondition::ContainsKeyword { .. } => {
            matches!(
                ctx.event_kind.as_str(),
                arkret_wire::event_kind_str::MESSAGE_CREATE
                    | arkret_wire::event_kind_str::MESSAGE_REVISE
            ) && ctx.body.as_deref().is_some_and(|body| {
                prepared.is_some_and(|words| {
                    words
                        .matches_folded(folded_body.get_or_init(|| arkret_push::fold_keyword(body)))
                })
            })
        }
        PushCondition::MentionsActor {} => ctx.mentions_actor == Some(true),
        PushCondition::IsDirectMessage {} => ctx.is_direct_message == Some(true),
        PushCondition::MemberCount { pattern } => {
            ctx.member_count.is_some_and(|count| match count {
                DisclosedMemberCount::Exact(n) => pattern.matches(n),
                DisclosedMemberCount::Bucket { lower, upper } => {
                    pattern.matches_bucket(lower, upper) == Ok(true)
                }
            })
        }
        PushCondition::StrandTrack { pattern } => matches_track(ctx, pattern),
        PushCondition::WatchState { pattern } => {
            effective_watch_level(ctx).is_some_and(|level| pattern.matches(level.as_wire()))
        }
    }
}

fn matches_track(ctx: &NotificationEvalContext, pattern: &str) -> bool {
    !ctx.is_sidecar
        && ctx
            .strand_tracks
            .iter()
            .any(|track| glob_match(pattern, track))
}

fn context_field<'a>(ctx: &'a NotificationEvalContext, field: &str) -> Option<&'a str> {
    match field {
        "scope_ref.realm_id" => match &ctx.scope_ref {
            Some(ScopeRef::Realm { realm_id }) => Some(realm_id.as_str()),
            _ => None,
        },
        "strand_id" if ctx.is_sidecar => None,
        "kind" => Some(ctx.event_kind.as_str()),
        "notification_kind" => Some(ctx.notification_kind.as_str()),
        "strand_id" => ctx.strand_id.as_ref().map(StrandId::as_str),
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
