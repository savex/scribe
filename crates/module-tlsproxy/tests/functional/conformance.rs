use scribe_module_api::Reload;
use scribe_module_conformance::{run_module_suite, BadConfig, ModuleCase};
use scribe_module_tlsproxy::TlsproxyModule;

#[test]
fn tlsproxy_module_conforms() {
    let mut case = ModuleCase::new(|| Box::new(TlsproxyModule::default()));
    // Port 0: any free one, so tests never meet.
    case.config = "[modules.tlsproxy]\nlisten = \"127.0.0.1:0\"\ndecrypt = [\"example.com\"]\n";
    case.reload = Some((
        "[modules.tlsproxy]\nlisten = \"127.0.0.1:0\"\ndecrypt = [\"*\"]\nnever = [\"example.net\"]\n",
        Reload::Live,
    ));
    case.bad_configs = vec![
        BadConfig {
            text: "[modules.tlsproxy]\nlisten = \"0.0.0.0:8899\"\n",
            line: 2,
            contains: "loopback",
        },
        BadConfig {
            text: "[modules.tlsproxy]\nlisten = \"8899\"\n",
            line: 2,
            contains: "loopback",
        },
        BadConfig {
            text: "[modules.tlsproxy]\ndecrypt = [\"https://example.com/\"]\n",
            line: 2,
            contains: "`https://example.com/` is not a host name",
        },
        BadConfig {
            text: "[modules.tlsproxy]\nnever = [\"*\"]\n",
            line: 2,
            contains: "not a host name",
        },
        BadConfig {
            text: "[modules.tlsproxy]\nhosts = []\n",
            line: 2,
            contains: "unknown field `hosts`",
        },
    ];
    run_module_suite(&case).unwrap();
}

#[test]
fn another_address_needs_a_restart() {
    use scribe_module_api::{ConfigDoc, Module};
    use scribe_test_support::{module_context, FakeClock};
    let mut m = TlsproxyModule::default();
    let doc = |text| ConfigDoc::new(text);
    m.configure(&doc("[modules.tlsproxy]\nlisten = \"127.0.0.1:0\"\n"))
        .unwrap();
    m.start(module_context(&FakeClock::default()).0).unwrap();
    let addr = m.addr().unwrap();
    assert_eq!(
        m.configure(&doc("[modules.tlsproxy]\nlisten = \"127.0.0.1:1\"\n"))
            .unwrap(),
        Reload::NeedsRestart(vec!["modules.tlsproxy.listen".into()])
    );
    assert_eq!(m.addr(), Some(addr), "the old one stays");
    m.stop();
    assert!(std::net::TcpStream::connect(addr).is_err(), "closed");
}
