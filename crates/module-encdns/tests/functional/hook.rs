//! The flow hook end to end: note, record and signal; config and the allow list.

use std::io::Write as _;

use scribe_core::Observation;
use scribe_module_api::{ConfigDoc, FlowContext, Module, ModuleHealth};
use scribe_module_encdns::{EncdnsModule, SIGNAL, USE};
use scribe_test_support::{flow, module_context, FakeClock, RecordingEmitter};
use serde_json::json;
use std::sync::Arc;

fn started(config: &str) -> (EncdnsModule, Arc<RecordingEmitter>) {
    let mut m = EncdnsModule::default();
    m.configure(&ConfigDoc::new(config)).unwrap();
    let (ctx, emitter) = module_context(&FakeClock::default());
    m.start(ctx).unwrap();
    (m, emitter)
}

fn run(m: &EncdnsModule, obs: &Observation) -> scribe_module_api::HookOutput {
    m.flow_hook().unwrap().on_flow(&FlowContext {
        event: &obs.event,
        head: obs.head.as_deref(),
    })
}

fn dot_by(process: &str) -> Observation {
    flow("198.51.100.53:853")
        .host("dns.example.net")
        .tls()
        .process(100, process)
        .observe()
}

#[test]
fn a_detected_flow_gets_a_note_a_record_and_a_signal() {
    let (m, emitter) = started("");
    let out = run(&m, &dot_by("/usr/bin/kdig"));
    assert_eq!(
        out.note,
        Some(json!({ "protocol": "dot", "resolver": "dns.example.net" }))
    );
    assert_eq!(out.signals.len(), 1);
    assert_eq!(out.signals[0].reason, SIGNAL);
    assert_eq!(
        out.signals[0].detail.as_deref(),
        Some("dot to dns.example.net by /usr/bin/kdig")
    );
    let records = emitter.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].kind, USE);
    assert_eq!(records[0].host.as_deref(), Some("dns.example.net"));
    assert_eq!(
        records[0].payload,
        json!({ "protocol": "dot", "resolver": "dns.example.net", "process": "/usr/bin/kdig", "port": 853 })
    );
}

#[test]
fn allowed_programs_get_no_signal_but_are_still_recorded() {
    let (m, emitter) = started(
        "[modules.encdns]\nallow_processes = [\"/usr/lib/firefox/firefox\", \"systemd-resolved\"]\n",
    );
    assert!(run(&m, &dot_by("/usr/lib/firefox/firefox"))
        .signals
        .is_empty());
    assert!(
        run(&m, &dot_by("/usr/lib/systemd/systemd-resolved"))
            .signals
            .is_empty(),
        "a bare file name matches in any folder"
    );
    assert_eq!(run(&m, &dot_by("/tmp/firefox/firefox2")).signals.len(), 1);
    assert_eq!(
        run(&m, &dot_by("/opt/firefox/firefox")).signals.len(),
        1,
        "a path entry matches only that path"
    );
    let unknown = flow("198.51.100.53:853")
        .host("dns.example.net")
        .tls()
        .observe();
    let out = run(&m, &unknown);
    assert_eq!(
        out.signals[0].detail.as_deref(),
        Some("dot to dns.example.net by an unknown program")
    );
    assert_eq!(emitter.records().len(), 5);
}

#[test]
fn the_builtin_list_finds_public_doh_and_can_be_turned_off() {
    let doh = flow("192.0.2.99:443").host("dns.google").tls().observe();
    let (m, _) = started("");
    assert_eq!(run(&m, &doh).note.unwrap()["protocol"], "doh");
    let (off, emitter) = started("[modules.encdns]\nbuiltin = false\n");
    assert!(run(&off, &doh).note.is_none());
    assert!(emitter.records().is_empty());
}

#[test]
fn names_come_from_the_config_and_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resolvers.txt");
    let mut f = std::fs::File::create(&path).unwrap();
    writeln!(f, "# office\nfile.example.net\nnot a name").unwrap();
    let config = format!(
        "[modules.encdns]\nbuiltin = false\nresolvers = [\"doh.example.net\"]\nresolver_file = {:?}\n",
        path.display().to_string()
    );
    let (m, _) = started(&config);
    for host in ["doh.example.net", "file.example.net"] {
        let obs = flow("198.51.100.53:443").host(host).tls().observe();
        assert_eq!(run(&m, &obs).note.unwrap()["resolver"], host);
    }
    assert!(matches!(m.health(), ModuleHealth::Degraded(d) if d.contains("1 line")));
    let eff = m.effective_config().unwrap();
    assert_eq!(eff["resolver_names"].as_integer(), Some(2));
}

#[test]
fn a_missing_resolver_file_is_a_config_error() {
    let mut m = EncdnsModule::default();
    let err = m
        .configure(&ConfigDoc::new(
            "[modules.encdns]\nresolver_file = \"/nonexistent/scribe-resolvers.txt\"\n",
        ))
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("/nonexistent/scribe-resolvers.txt"),
        "{err}"
    );
}

#[test]
fn a_paused_module_does_nothing() {
    let (mut m, emitter) = started("");
    m.pause();
    assert_eq!(run(&m, &dot_by("/usr/bin/kdig")), Default::default());
    m.resume();
    assert!(run(&m, &dot_by("/usr/bin/kdig")).note.is_some());
    assert_eq!(emitter.records().len(), 1);
}

#[test]
fn ordinary_flows_produce_nothing() {
    let (m, emitter) = started("");
    let obs = flow("192.0.2.10:443")
        .host("api.example.com")
        .tls()
        .observe();
    assert_eq!(run(&m, &obs), Default::default());
    assert!(emitter.records().is_empty());
}
