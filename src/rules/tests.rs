use super::dnd::CompiledDnd;
use super::evaluation::glob_match;
use super::*;

#[test]
fn private_rules_use_the_verified_scope_even_in_a_shared_strand_view() {
    let private_realm =
        RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI".to_owned()).unwrap();
    let project_realm =
        RealmId::new("ak:realm:ASIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi".to_owned()).unwrap();
    let rules = parse_push_rules(&serde_json::json!({"rules":[
        {"rule_key":"project","kind":"override","enabled":true,"evaluation_locus":"client",
         "conditions":[{"kind":"strand_track","pattern":"discussion"}],"actions":["dont_notify"]},
        {"rule_key":"private","kind":"content","enabled":true,"evaluation_locus":"client",
         "conditions":[{"kind":"field_match","field":"scope_ref.realm_id","pattern":private_realm.as_str()}],
         "actions":["notify"]}
    ]})).unwrap();
    let mut ctx = NotificationEvalContext {
        scope_ref: Some(ScopeRef::realm(private_realm)),
        is_sidecar: true,
        strand_tracks: ["discussion".to_owned()].into(),
        realm_watch_level: Some(WatchLevel::Muted),
        is_e2ee: true,
        local_decrypted: true,
        ..Default::default()
    };
    let private = evaluate_notification(Some(&rules), None, &ctx);
    assert!(private.should_notify);
    assert_eq!(private.matched_rule_key.as_deref(), Some("private"));
    ctx.scope_ref = Some(ScopeRef::realm(project_realm));
    ctx.is_sidecar = false;
    ctx.realm_watch_level = None;
    assert_eq!(
        evaluate_notification(Some(&rules), None, &ctx)
            .matched_rule_key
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
                "rule_key": "override.mute",
                "kind": "override",
                "enabled": true,
                "evaluation_locus": "client",
                "conditions": [{"kind": "field_match", "field": "scope_ref.realm_id", "pattern": test_realm.as_str()}],
                "actions": ["dont_notify"]
            },
            {
                "rule_key": "underride.all",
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
    assert_eq!(decision.matched_rule_key.as_deref(), Some("override.mute"));
}

#[test]
fn first_enabled_match_uses_document_order_within_kind() {
    let rules = parse_push_rules(&serde_json::json!({
        "rules": [
            {
                "rule_key": "override.all",
                "kind": "override",
                "enabled": true,
                "evaluation_locus": "client",
                "conditions": [],
                "actions": ["notify"]
            },
            {
                "rule_key": "override.mute",
                "kind": "override",
                "enabled": true,
                "evaluation_locus": "client",
                "conditions": [],
                "actions": ["dont_notify"]
            }
        ]
    }))
    .expect("rules");

    let decision = evaluate_notification(Some(&rules), None, &NotificationEvalContext::default());

    assert!(decision.should_notify);
    assert_eq!(decision.matched_rule_key.as_deref(), Some("override.all"));
}

#[test]
fn explicit_rules_take_precedence_over_non_muted_defaults() {
    let rules = parse_push_rules(&serde_json::json!({"rules":[
        {"rule_key":"alert","kind":"content","enabled":true,"evaluation_locus":"client",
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
        {"rule_key":"first","kind":"content","enabled":true,"evaluation_locus":"client",
         "conditions":[{"kind":"contains_keyword","keywords":["Straße"]}],"actions":["dont_notify"]},
        {"rule_key":"second","kind":"content","enabled":true,"evaluation_locus":"client",
         "conditions":[],"actions":["notify"]}
    ]});
    let context = NotificationEvalContext {
        event_kind: "ak.message.revise".into(),
        body: Some("STRASSE".into()),
        ..Default::default()
    };
    let rules = parse_push_rules(&doc).unwrap();
    let decision = evaluate_notification(Some(&rules), None, &context);
    assert_eq!(decision.matched_rule_key.as_deref(), Some("first"));
    assert!(!decision.should_notify);
    doc["rules"][0]["evaluation_locus"] = serde_json::json!("server");
    doc["rules"][1]["kind"] = serde_json::json!("override");
    assert_eq!(
        parse_push_rules(&doc).unwrap_err().wire_code(),
        "schema_violation"
    );
}

#[test]
fn stored_rule_errors_follow_schema_then_locus_then_bucket() {
    let mut doc = serde_json::json!({"rules":[
        {"rule_key":"small","kind":"content","enabled":true,"evaluation_locus":"server",
         "conditions":[{"kind":"member_count","pattern":{"op":"lte","value":10}}],"actions":["notify"],"extra":true}
    ]});
    let error = |doc: &serde_json::Value| {
        parse_push_rules_for_buckets(doc, &[(1, None)])
            .unwrap_err()
            .wire_code()
    };
    assert_eq!(error(&doc), "schema_violation");
    doc["rules"][0].as_object_mut().unwrap().remove("extra");
    assert_eq!(error(&doc), "unsupported_feature");
    doc["rules"][0]["evaluation_locus"] = serde_json::json!("client");
    assert_eq!(error(&doc), "param_invalid");
}

#[test]
fn keyword_material_tracks_exact_configuration_without_retaining_a_body() {
    let mut rules = parse_push_rules(&serde_json::json!({"rules":[
        {"rule_key":"match","kind":"content","enabled":true,"evaluation_locus":"client",
        "conditions":[{"kind":"contains_keyword","keywords":["É","Straße"]}],"actions":["notify"]}
    ]}))
    .unwrap();
    let mut evaluator = NotificationEvaluator::default();
    let mut ctx = NotificationEvalContext {
        event_kind: "ak.message.create".into(),
        ..Default::default()
    };
    for (body, expected) in [
        (Some("e\u{301}"), true),
        (Some("STRASSE"), true),
        (None, false),
        (Some("other"), false),
    ] {
        ctx.body = body.map(str::to_owned);
        assert_eq!(
            evaluator
                .evaluate(Some(&rules.clone()), None, &ctx)
                .should_notify,
            expected
        );
        assert_eq!(evaluator.preparations, 1);
    }
    rules.rules[0].conditions[0] = PushCondition::ContainsKeyword {
        keywords: vec!["other".into()],
    };
    assert!(evaluator.evaluate(Some(&rules), None, &ctx).should_notify);
    assert_eq!(evaluator.preparations, 2);
    evaluator.evaluate(None, None, &ctx);
    assert!(evaluator.evaluate(Some(&rules), None, &ctx).should_notify);
    assert_eq!(evaluator.preparations, 3);
}

#[test]
fn count_thresholds_use_authorized_disclosures() {
    let doc = serde_json::json!({"rules":[
        {"rule_key":"small","kind":"content","enabled":true,"evaluation_locus":"client",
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
            "rule_key": "mention",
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
    assert!(decision.unresolved_client_evaluation);
    assert_eq!(decision.matched_rule_key, None);
    assert!(!decision.should_notify);
}

#[test]
fn server_locus_user_rule_is_rejected_as_unsupported_feature() {
    let rejection = parse_push_rules(&serde_json::json!({
        "rules": [{
            "rule_key": "override.mute",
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
        {"rule_key":"override.other","kind":"override","enabled":true,
         "evaluation_locus":"client","conditions":[{"kind":"mentions_actor"}],
         "actions":["notify","highlight","sound_default"]},
        {"rule_key":"override.priority","kind":"override","enabled":true,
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
            assert_eq!(result.actions, [PushRuleAction::DontNotify]);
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
    let dnd = CompiledDnd::new(parse_dnd_settings(&doc).unwrap()).unwrap();
    for (instant, minute, active) in [
        ("2025-03-09T06:59:00Z", 119, false),
        ("2025-03-09T07:00:00Z", 180, false),
        ("2025-11-02T05:30:00Z", 90, true),
        ("2025-11-02T06:30:00Z", 90, true),
    ] {
        let local = dnd.minute_at(instant.parse().unwrap());
        assert_eq!(local, Some(minute));
        assert_eq!(dnd.active(local), active);
    }
}

#[test]
fn dnd_periods_use_half_open_and_cross_midnight_semantics() {
    let dnd = parse_dnd_settings(&dnd_document(serde_json::json!([
        {"start": "22:00", "end": "08:00"}
    ])))
    .expect("canonical DND document");

    let dnd = CompiledDnd::new(dnd).unwrap();
    assert!(!dnd.active(Some(8 * 60)));
    assert!(dnd.active(Some(22 * 60)));
    assert!(dnd.active(Some(23 * 60 + 59)));
    assert!(dnd.active(Some(0)));
    assert!(dnd.active(Some(7 * 60 + 59)));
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
    assert!(
        CompiledDnd::new(settings.clone())
            .unwrap()
            .active(Some(12 * 60))
    );

    all_day["dnd"]["schedule"]["periods"] = serde_json::json!([{"start": "08:00", "end": "09:00"}]);
    assert!(parse_dnd_settings(&all_day).is_err());
}

/// The coarse server-side watch gate and user rule evaluation are separate
/// truths. When a rule set is rejected, its outcome must not be attributed
/// to a user rule: `matched_rule_key` stays `None` and the decision reports
/// the built-in policy, so an operator cannot read a suppression as "the
/// actor's rule fired".
#[test]
fn rejected_rules_do_not_borrow_authority_from_the_coarse_watch_gate() {
    let document = serde_json::json!({
        "rules": [{
            "rule_key": "override.mute",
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
    assert_eq!(decision.matched_rule_key, None);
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
    assert_eq!(muted.matched_rule_key, None);
}

#[test]
fn multiple_tracks_share_one_ordered_chain_and_wait_for_decryption() {
    let rules = parse_push_rules(&serde_json::json!({"rules":[
        {"rule_key":"first","kind":"override","enabled":true,"evaluation_locus":"client",
        "conditions":[{"kind":"strand_track","pattern":"synth*"}],"actions":["dont_notify"]},
        {"rule_key":"second","kind":"override","enabled":true,"evaluation_locus":"client",
        "conditions":[{"kind":"strand_track","pattern":"discussion"}],"actions":["notify"]}
    ]}))
    .unwrap();
    let mut ctx = NotificationEvalContext {
        strand_tracks: ["discussion".into(), "synthesis".into()].into(),
        ..Default::default()
    };
    let decision = evaluate_notification(Some(&rules), None, &ctx);
    assert_eq!(decision.matched_rule_key.as_deref(), Some("first"));
    assert!(!decision.should_notify);
    ctx.is_e2ee = true;
    let pending = evaluate_notification(Some(&rules), None, &ctx);
    assert!(pending.unresolved_client_evaluation && pending.matched_rule_key.is_none());
    ctx.local_decrypted = true;
    ctx.strand_tracks.remove("synthesis");
    assert!(evaluate_notification(Some(&rules), None, &ctx).should_notify);
}

#[test]
fn implicit_watch_never_overrides_mute_all_or_private_scope() {
    let rules = parse_push_rules(&serde_json::json!({"rules":[
        {"rule_key":"implicit","kind":"override","enabled":true,"evaluation_locus":"client",
        "conditions":[{"kind":"watch_state","pattern":"participating"}],"actions":["notify"]}
    ]}))
    .unwrap();
    for assigned in [true, false] {
        let mut ctx = NotificationEvalContext {
            assigned_to_actor: assigned,
            schedule_target: !assigned,
            ..Default::default()
        };
        for (level, expected) in [
            (None, true),
            (Some(WatchLevel::MentionsOnly), true),
            (Some(WatchLevel::All), false),
            (Some(WatchLevel::Muted), false),
        ] {
            ctx.realm_watch_level = level;
            assert_eq!(
                evaluate_notification(Some(&rules), None, &ctx).should_notify,
                expected
            );
        }
        ctx.realm_watch_level = None;
        ctx.is_sidecar = true;
        assert!(!evaluate_notification(Some(&rules), None, &ctx).should_notify);
    }
}

#[test]
fn cached_schedule_tracks_configuration_changes() {
    let mut evaluator = NotificationEvaluator::default();
    let ctx = NotificationEvalContext {
        now: Some("2025-01-01T00:30:00Z".parse().unwrap()),
        ..Default::default()
    };
    let mut dnd = parse_dnd_settings(&dnd_document(
        serde_json::json!([{"start":"08:00","end":"09:00"}]),
    ))
    .unwrap();
    assert!(evaluator.evaluate(None, Some(&dnd), &ctx).dnd_suppressed);
    dnd.schedule.timezone = "America/New_York".into();
    assert!(evaluator.evaluate(None, Some(&dnd), &ctx).should_notify);
}

#[cfg(not(target_arch = "wasm32"))]
proptest::proptest! {
    #[test]
    fn glob_agrees_with_dynamic_program(pattern in "[ab*ß]{0,32}", value in "[abß]{0,32}") {
        let mut matched=vec![false;value.chars().count()+1];
        matched[0]=true;
        for p in pattern.chars() {
            let previous=matched.clone();
            matched[0]=p=='*' && previous[0];
            for (i,c) in value.chars().enumerate() {
                matched[i+1]=if p=='*' { matched[i] || previous[i+1] } else {previous[i] && p==c};
            }
        }
        proptest::prop_assert_eq!(glob_match(&pattern,&value),*matched.last().unwrap());
    }

    #[test]
    fn circular_periods_must_be_sorted_disjoint_and_nonadjacent(
        pairs in proptest::collection::vec((0u16..1440,0u16..1440),0..6)
    ) {
        let format_time=|m:u16| format!("{:02}:{:02}",m/60,m%60);
        let periods=pairs.iter().map(|&(a,b)|serde_json::json!({"start":format_time(a),"end":format_time(b)})).collect();
        let settings=parse_dnd_settings(&dnd_document(Value::Array(periods)));
        let expected=pairs.iter().all(|(a,b)|a!=b) && pairs.windows(2).all(|p| p[0].0<p[1].0)
            && (pairs.len()<2 || pairs.iter().zip(pairs.iter().cycle().skip(1)).all(|(&(a,b),&(c,_))| (b+1440-a)%1440 < (c+1440-a)%1440));
        proptest::prop_assert_eq!(settings.is_ok(),expected);
        if let Ok(settings) = settings {
            let compiled = CompiledDnd::new(settings.clone()).unwrap();
            for m in 0..1440 {
                let active=pairs.iter().any(|&(a,b)| if a<b {a<=m && m<b} else {m>=a || m<b});
                proptest::prop_assert_eq!(compiled.active(Some(m)),active);
            }
        }
    }
}
