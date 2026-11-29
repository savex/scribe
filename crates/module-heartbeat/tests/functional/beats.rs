use std::time::Duration;

use scribe_core::Clock;
use scribe_module_api::{ConfigDoc, Module};
use scribe_module_heartbeat::{HeartbeatModule, BEAT, SEQ_KEY};
use scribe_test_support::{module_context, FakeClock};
use serde_json::Value;

fn configured(text: &str) -> HeartbeatModule {
    let mut module = HeartbeatModule::default();
    module.configure(&ConfigDoc::new(text)).unwrap();
    module
}

fn seqs(records: &[scribe_core::ModuleRecord]) -> Vec<u64> {
    records
        .iter()
        .map(|r| r.payload["seq"].as_u64().unwrap())
        .collect()
}

#[test]
fn beats_at_start_and_on_every_tick_with_rising_numbers() {
    let clock = FakeClock::default();
    let (ctx, emitted) = module_context(&clock);
    let mut module = configured("[modules.heartbeat]\nevery = \"30s\"\n");
    module.start(ctx).unwrap();
    assert_eq!(module.source().unwrap().interval(), Duration::from_secs(30));
    for _ in 0..2 {
        clock.advance(Duration::from_secs(30));
        module.source().unwrap().tick(clock.now());
    }
    let records = emitted.records();
    assert_eq!(seqs(&records), [1, 2, 3]);
    assert!(records
        .iter()
        .all(|r| r.kind == BEAT && r.module == "heartbeat"));
    assert_eq!(records[0].payload["first"], true);
    assert_eq!(records[1].payload["first"], false);
    assert_eq!(records[2].payload["every_s"], 30);
    assert_eq!(
        records[2].payload["started_ms"], records[0].payload["started_ms"],
        "the start of this run"
    );
    assert_eq!(
        emitted.state().last().unwrap(),
        &(SEQ_KEY.to_owned(), Value::from(3))
    );
}

#[test]
fn numbers_continue_after_a_restart() {
    let clock = FakeClock::default();
    let (mut ctx, emitted) = module_context(&clock);
    ctx.state.insert(SEQ_KEY.into(), Value::from(41));
    let mut module = configured("");
    module.start(ctx).unwrap();
    assert_eq!(seqs(&emitted.records()), [42]);
    assert_eq!(module.source().unwrap().interval(), Duration::from_secs(60));
}

#[test]
fn no_beats_while_paused() {
    let clock = FakeClock::default();
    let (ctx, emitted) = module_context(&clock);
    let mut module = configured("");
    module.start(ctx).unwrap();
    module.pause();
    module.source().unwrap().tick(clock.now());
    module.resume();
    module.source().unwrap().tick(clock.now());
    assert_eq!(seqs(&emitted.records()), [1, 2]);
}
