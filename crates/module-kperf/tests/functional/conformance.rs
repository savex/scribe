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
            text: "[modules.kperf.health]\nretrans_ratio = 5\n",
            line: 2,
            contains: "retrans_ratio must be between 0 and 1",
        },
        BadConfig {
            text: "[modules.kperf.health]\nenabled = true\nfor_intervals = 0\n",
            line: 3,
            contains: "for_intervals must be between 1 and 1000",
        },
        BadConfig {
            text: "[modules.kperf.health]\ncpu_pressure = -1\n",
            line: 2,
            contains: "cpu_pressure must be between 0 and 100",
        },
        BadConfig {
            text: "[modules.kperf.sections]\ncpu = \"log\"\n",
            line: 2,
            contains: "cpu = \"log\" needs perf = true",
        },
        BadConfig {
            text: "[modules.kperf]\nperf = true\nperf_hardware = \"sometimes\"\n",
            line: 3,
            contains: "unknown variant",
        },
        BadConfig {
            text: "[modules.kperf]\ncapture_max = \"2h\"\n",
            line: 2,
            contains: "capture_max must be between 1s and 1h",
        },
        BadConfig {
            text: "[modules.kperf]\nperf = true\nperf_cgroups = [\"../etc\"]\n",
            line: 3,
            contains: "is not a cgroup path",
        },
        BadConfig {
            text: "[modules.kperf]\ncounters = true\n",
            line: 2,
            contains: "unknown field `counters`",
        },
    ];
    run_module_suite(&case).unwrap();
}
