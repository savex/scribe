use scribe_module_api::Reload;
use scribe_module_conformance::{run_module_suite, BadConfig, ModuleCase};
use scribe_module_encdns::EncdnsModule;

#[test]
fn encdns_module_conforms() {
    let mut case = ModuleCase::new(|| Box::new(EncdnsModule::default()));
    case.config =
        "[modules]\nenabled = [\"encdns\"]\n[modules.encdns]\nresolvers = [\"doh.example.net\"]\n";
    case.reload = Some((
        "[modules.encdns]\nbuiltin = false\nallow_processes = [\"kdig\"]\n",
        Reload::Live,
    ));
    case.bad_configs = vec![
        BadConfig {
            text: "[modules.encdns]\nresolvers = [\"not a name\"]\n",
            line: 2,
            contains: "`not a name` is not a host name",
        },
        BadConfig {
            text: "[modules.encdns]\nbuiltin = \"yes\"\n",
            line: 2,
            contains: "invalid type",
        },
        BadConfig {
            text: "[modules.encdns]\nallow = []\n",
            line: 2,
            contains: "unknown field `allow`",
        },
        BadConfig {
            text: "[modules.encdns]\nallow_processes = [\"\"]\n",
            line: 2,
            contains: "empty entry",
        },
    ];
    run_module_suite(&case).unwrap();
}
