use scribe_module_api::Reload;
use scribe_module_conformance::{run_module_suite, BadConfig, ModuleCase};
use scribe_module_heartbeat::HeartbeatModule;

#[test]
fn heartbeat_module_conforms() {
    let mut case = ModuleCase::new(|| Box::new(HeartbeatModule::default()));
    case.config = "[modules]\nenabled = [\"heartbeat\"]\n[modules.heartbeat]\nevery = \"30s\"\n";
    case.reload = Some((
        "[modules.heartbeat]\nevery = \"2m\"\n",
        Reload::NeedsRestart(vec!["modules.heartbeat.every".into()]),
    ));
    case.bad_configs = vec![
        BadConfig {
            text: "[modules.heartbeat]\nevery = \"1s\"\n",
            line: 2,
            contains: "between 5s and 3600s",
        },
        BadConfig {
            text: "[modules.heartbeat]\nevery = \"2h\"\n",
            line: 2,
            contains: "between 5s and 3600s",
        },
        BadConfig {
            text: "[modules.heartbeat]\nevery = \"30s\"\nrate = 1\n",
            line: 3,
            contains: "unknown field `rate`",
        },
    ];
    run_module_suite(&case).unwrap();
}
