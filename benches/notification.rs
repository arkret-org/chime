//! cargo bench --locked --bench notification
//! Separate parse, first use, steady state and replacement costs.
use std::hint::black_box;
use std::time::Instant;

use chime::{NotificationEvalContext, NotificationEvaluator, parse_push_rules};
use serde_json::json;

fn main() {
    println!("rules,body_bytes,keywords_per_rule,case,iterations,median_ns_per_event");
    for count in [1, 8, 32] {
        for size in [128, 4096, 16384] {
            for keywords in [1, 8] {
                let rules: Vec<_> = (0..count).map(|n| {
                    let words: Vec<_> = (0..keywords).map(|k| format!("topic-{n:02}-{k:02}")).collect();
                    json!({"kind":"content","rule_key":format!("content.{n}"),"enabled":true,
                        "evaluation_locus":"client","conditions":[{"kind":"contains_keyword","keywords":words}],
                        "actions":["notify"]})
                }).collect();
                let doc = json!({"rules":rules});
                let rules = parse_push_rules(&doc).unwrap();
                let mut changed = doc.clone();
                changed["rules"][0]["conditions"][0]["keywords"][0] = json!("Été");
                let changed = parse_push_rules(&changed).unwrap();
                let iterations = (800_000 / (size * count * keywords)).clamp(8, 2000);
                let measure = |case: &str, run: &mut dyn FnMut()| {
                    let mut samples = [0; 9];
                    for sample in &mut samples {
                        let start = Instant::now();
                        for _ in 0..iterations {
                            run();
                        }
                        *sample = start.elapsed().as_nanos() / iterations as u128;
                    }
                    samples.sort_unstable();
                    println!(
                        "{count},{size},{keywords},{case},{iterations},{}",
                        samples[4]
                    );
                };
                measure("parse", &mut || {
                    black_box(parse_push_rules(black_box(&doc)).unwrap());
                });
                let suffix = format!(" TOPIC-{:02}-{:02}", count - 1, keywords - 1);
                for (case, body, config, expected) in [
                    (
                        "last",
                        "x".repeat(size - suffix.len()) + &suffix,
                        &rules,
                        Some(count - 1),
                    ),
                    (
                        "first",
                        "TOPIC-00-00".to_owned() + &"x".repeat(size - 11),
                        &rules,
                        Some(0),
                    ),
                    ("miss", "x".repeat(size), &rules, None),
                    (
                        "unicode",
                        "E\u{301}TE\u{301}".to_owned() + &"x".repeat(size - 7),
                        &changed,
                        Some(0),
                    ),
                ] {
                    let ctx = NotificationEvalContext {
                        body: Some(body),
                        event_kind: "ak.message.create".into(),
                        ..Default::default()
                    };
                    let mut evaluator = NotificationEvaluator::default();
                    assert_eq!(
                        evaluator
                            .evaluate(Some(config), None, &ctx)
                            .matched_rule_key,
                        expected.map(|i| format!("content.{i}"))
                    );
                    measure(case, &mut || {
                        black_box(evaluator.evaluate(
                            Some(black_box(config)),
                            None,
                            black_box(&ctx),
                        ));
                    });
                    if case == "last" {
                        measure("cold", &mut || {
                            black_box(NotificationEvaluator::default().evaluate(
                                Some(config),
                                None,
                                &ctx,
                            ));
                        });
                        let mut switch = false;
                        measure("edit", &mut || {
                            switch = !switch;
                            black_box(evaluator.evaluate(
                                Some(if switch { &changed } else { config }),
                                None,
                                &ctx,
                            ));
                        });
                    }
                }
            }
        }
    }
}
