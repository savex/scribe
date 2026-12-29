//! The module's API service and its `scribe tlsproxy` output.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scribe_api::access::Caller;
use scribe_module_api::{BoxFuture, ModuleRecord, RecordReader};
use scribe_module_tlsproxy::api::pb::tlsproxy_server::Tlsproxy;
use scribe_module_tlsproxy::api::pb::{CertificateRequest, ListRequest, RequestList};
use scribe_module_tlsproxy::api::{render, TlsproxyApi};
use scribe_module_tlsproxy::ca;
use serde_json::json;

struct Fake;

impl RecordReader for Fake {
    fn records<'a>(
        &'a self,
        kind: &'a str,
        host: Option<&'a str>,
        _: Option<SystemTime>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ModuleRecord>, String>> {
        assert_eq!(
            (kind, host, limit),
            ("tlsproxy.request", Some("example.com"), 100)
        );
        Box::pin(async {
            Ok([Some("/usr/bin/curl"), None]
                .map(|process| ModuleRecord {
                    ts: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                    module: "tlsproxy".into(),
                    kind: "tlsproxy.request".into(),
                    schema: 1,
                    host: Some("example.com".into()),
                    payload: json!({
                        "method": "GET", "url": "https://example.com/a", "process": process
                    }),
                })
                .to_vec())
        })
    }
}

fn request<T>(r: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(r);
    request.extensions_mut().insert(Caller {
        user: "alice".into(),
        ..Caller::default()
    });
    request
}

#[test]
fn requests_are_listed_and_the_certificate_given() {
    let dir = scribe_test_support::tempdir().unwrap();
    let api = TlsproxyApi::new(Arc::new(Fake), dir.path());
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let ask = ListRequest {
            host: "Example.com.".into(),
            ..Default::default()
        };
        let list = api.list(request(ask)).await.unwrap().into_inner();
        assert_eq!(
            render(&list),
            "2023-11-14T22:13:20Z  GET     https://example.com/a  (/usr/bin/curl)\n\
             2023-11-14T22:13:20Z  GET     https://example.com/a\n"
        );
        let none = api.certificate(request(CertificateRequest {})).await;
        assert_eq!(none.unwrap_err().code(), tonic::Code::Unavailable);
        std::fs::write(dir.path().join(ca::CERT_FILE), "PEM").unwrap();
        let given = api.certificate(request(CertificateRequest {})).await;
        assert_eq!(given.unwrap().into_inner().pem, "PEM");
        // No identity, no answer.
        assert!(api
            .certificate(tonic::Request::new(CertificateRequest {}))
            .await
            .is_err());
    });
    assert_eq!(render(&RequestList::default()), "no requests stored\n");
}
