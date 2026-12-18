//! The module's API service and its `scribe encdns` output.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_api::access::Caller;
use scribe_module_api::{BoxFuture, ModuleRecord, RecordReader};
use scribe_module_encdns::api::pb::encdns_server::Encdns;
use scribe_module_encdns::api::pb::{ListRequest, Use, UseList};
use scribe_module_encdns::api::{render, summarize, EncdnsApi, MAX_RECORDS};
use serde_json::json;

fn record(secs: u64, resolver: &str, protocol: &str, process: Option<&str>) -> ModuleRecord {
    ModuleRecord {
        ts: UNIX_EPOCH + Duration::from_secs(secs),
        module: "encdns".into(),
        kind: "encdns.use".into(),
        schema: 1,
        host: Some(resolver.into()),
        payload: json!({ "protocol": protocol, "resolver": resolver, "process": process, "port": 853 }),
    }
}

/// kind, host, since, limit
type Asked = (String, Option<String>, Option<SystemTime>, usize);

#[derive(Default)]
struct Fake {
    asked: Mutex<Vec<Asked>>,
}

impl RecordReader for Fake {
    fn records<'a>(
        &'a self,
        kind: &'a str,
        host: Option<&'a str>,
        since: Option<SystemTime>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ModuleRecord>, String>> {
        self.asked
            .lock()
            .unwrap()
            .push((kind.to_owned(), host.map(str::to_owned), since, limit));
        Box::pin(async move {
            Ok(vec![
                record(
                    1_700_000_000,
                    "dns.example.net",
                    "dot",
                    Some("/usr/bin/kdig"),
                ),
                record(
                    1_700_000_060,
                    "dns.example.net",
                    "dot",
                    Some("/usr/bin/kdig"),
                ),
            ])
        })
    }
}

fn request(r: ListRequest) -> tonic::Request<ListRequest> {
    let mut request = tonic::Request::new(r);
    request.extensions_mut().insert(Caller {
        user: "alice".into(),
        uid: Some(1000),
        pid: Some(1),
        privileged: false,
        groups: vec![],
        ..Caller::default()
    });
    request
}

#[test]
fn records_are_grouped_by_resolver_protocol_and_program() {
    let list = summarize(&[
        record(
            1_700_000_100,
            "doh.example.net",
            "doh",
            Some("/usr/lib/firefox/firefox"),
        ),
        record(
            1_700_000_000,
            "dns.example.net",
            "dot",
            Some("/usr/bin/kdig"),
        ),
        record(
            1_700_000_050,
            "dns.example.net",
            "dot",
            Some("/usr/bin/kdig"),
        ),
        record(1_700_000_070, "dns.example.net", "doq", None),
    ]);
    assert_eq!(list.records, 4);
    assert!(!list.truncated);
    let rows: Vec<(&str, &str, &str, u64, i64, i64)> = list
        .items
        .iter()
        .map(|u| {
            (
                u.resolver.as_str(),
                u.protocol.as_str(),
                u.process.as_str(),
                u.connections,
                u.first_ms,
                u.last_ms,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "dns.example.net",
                "dot",
                "/usr/bin/kdig",
                2,
                1_700_000_000_000,
                1_700_000_050_000
            ),
            (
                "dns.example.net",
                "doq",
                "",
                1,
                1_700_000_070_000,
                1_700_000_070_000
            ),
            (
                "doh.example.net",
                "doh",
                "/usr/lib/firefox/firefox",
                1,
                1_700_000_100_000,
                1_700_000_100_000
            ),
        ],
        "least recently seen first"
    );
}

#[tokio::test]
async fn list_reads_the_newest_records_with_filters() {
    let reader = Arc::new(Fake::default());
    let api = EncdnsApi::new(reader.clone());
    let got = api
        .list(request(ListRequest::default()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(got.items.len(), 1);
    assert_eq!(got.items[0].connections, 2);
    api.list(request(ListRequest {
        resolver: " DNS.Example.net. ".into(),
        since_ms: Some(5_000),
    }))
    .await
    .unwrap();
    let asked = reader.asked.lock().unwrap().clone();
    assert_eq!(asked[0], ("encdns.use".into(), None, None, MAX_RECORDS));
    assert_eq!(
        asked[1],
        (
            "encdns.use".into(),
            Some("dns.example.net".into()),
            Some(UNIX_EPOCH + Duration::from_secs(5)),
            MAX_RECORDS
        )
    );
}

#[tokio::test]
async fn a_call_without_an_identity_is_refused() {
    let err = EncdnsApi::new(Arc::new(Fake::default()))
        .list(tonic::Request::new(ListRequest::default()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
}

#[test]
fn the_list_prints_as_a_table() {
    let list = UseList {
        items: vec![
            Use {
                resolver: "dns.example.net".into(),
                protocol: "dot".into(),
                process: "/usr/bin/kdig".into(),
                connections: 2,
                first_ms: 1_700_000_000_000,
                last_ms: 1_700_000_000_000,
            },
            Use {
                resolver: "198.51.100.53".into(),
                protocol: "doq".into(),
                process: String::new(),
                connections: 1,
                first_ms: 1_700_000_000_000,
                last_ms: 1_700_000_000_000,
            },
        ],
        records: MAX_RECORDS as u32,
        truncated: true,
    };
    assert_eq!(
        render(&list),
        "LAST SEEN                 PROTOCOL   CONNS  RESOLVER         PROGRAM\n\
         2023-11-14T22:13:20Z      dot            2  dns.example.net  /usr/bin/kdig\n\
         2023-11-14T22:13:20Z      doq            1  198.51.100.53    (unknown)\n\
         (from the newest 10000 connections only; use --since or --resolver to narrow it)\n"
    );
    assert_eq!(render(&UseList::default()), "no encrypted DNS use stored\n");
}
