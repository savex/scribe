use scribe_module_api::Reload;
use scribe_module_conformance::{run_module_suite, BadConfig, ModuleCase};
use scribe_module_kperf::KperfModule;

#[test]
fn kperf_module_conforms() {
    let mut case = ModuleCase::new(|| Box::new(KperfModule::default()));
    case.config = "[modules]\nenabled = [\"kperf\"]\n[modules.kperf]\ninterval = \"30s\"\n";
    case.reload = Some((
        "[modules.kperf]\ninterval = \"2m\"\n[modules.kperf.sections]\nsched = \"log\"\n",
        Reload::Live,
    ));
    case.bad_configs = vec![
        BadConfig {
            text: "[modules.kperf]\ninterval = \"5s\"\n",
            line: 2,
            contains: "between 10s and 3600s",
        },
        BadConfig {
            text: "[modules.kperf]\nmax_interfaces = 0\n",
            line: 2,
            contains: "between 1 and 64",
        },
        BadConfig {
            text: "[modules.kperf.sections]\nnet = \"log\"\ndisk = \"log\"\n",
            line: 3,
            contains: "can log only net and sched",
        },
        BadConfig {
            text: "[modules.kperf.sections]\nnet = \"sometimes\"\n",
            line: 2,
            contains: "unknown variant",
        },
        BadConfig {
            text: "[modules.kperf]\ncounters = true\n",
            line: 2,
            contains: "unknown field `counters`",
        },
    ];
    run_module_suite(&case).unwrap();
}
