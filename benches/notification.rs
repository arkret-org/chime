//! cargo bench --locked --bench notification
//! Excludes rule parsing, input generation and output. Each body is scanned
//! through the last keyword, with a single hit on the last rule.
use std::hint::black_box;
use std::time::Instant;

use chime::{NotificationEvalContext, NotificationEvaluator, parse_push_rules};
use serde_json::json;

fn main() {
    println!("rules,body_bytes,keywords_per_rule,iterations,median_ns_per_event");
    for count in [1, 8, 32] {
        for size in [128, 4096, 16384] {
            for keywords in [1, 8] {
                let rules: Vec<_> = (0..count).map(|n| {
                    let words: Vec<_> = (0..keywords).map(|k| format!("topic-{n:02}-{k:02}")).collect();
                    json!({"kind":"content","rule_key":format!("content.{n}"),"enabled":true,
                        "evaluation_locus":"client","conditions":[{"kind":"contains_keyword","keywords":words}],
                        "actions":["notify"]})
                }).collect();
                let rules = parse_push_rules(&json!({"rules":rules})).unwrap();
                let suffix = format!(" TOPIC-{:02}-{:02}", count - 1, keywords - 1);
                let ctx = NotificationEvalContext {
                    body: Some("x".repeat(size - suffix.len()) + &suffix),
                    event_kind: "ak.message.create".into(),
                    ..Default::default()
                };
                let mut evaluator = NotificationEvaluator::default();
                let mut run = || {
                    black_box(evaluator.evaluate(Some(black_box(&rules)), None, black_box(&ctx)))
                };
                assert_eq!(
                    run().matched_rule_key,
                    Some(format!("content.{}", count - 1))
                );
                let iterations = (800_000 / (size * count * keywords)).clamp(8, 2000);
                let mut samples = [0; 9];
                for sample in &mut samples {
                    let start = Instant::now();
                    for _ in 0..iterations {
                        run();
                    }
                    *sample = start.elapsed().as_nanos() / iterations as u128;
                }
                samples.sort_unstable();
                println!("{count},{size},{keywords},{iterations},{}", samples[4]);
            }
        }
    }
}
