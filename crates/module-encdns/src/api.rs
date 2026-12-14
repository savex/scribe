//! The module's API (specs 7.4.5): the `scribe.v1.modules.encdns.Encdns` service, served by
//! scribed while the module is enabled, and the `scribe encdns …` subcommand.

/// Generated messages and, per feature, `encdns_server` / `encdns_client`.
#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod pb {
    tonic::include_proto!("scribe.v1.modules.encdns");
}

/// The most `encdns.use` records one `List` call reads (the newest ones).
pub const MAX_RECORDS: usize = 10_000;

/// Groups stored `encdns.use` records by resolver, protocol and program, least recently seen
/// first.
pub fn summarize(records: &[scribe_core::ModuleRecord]) -> pb::UseList {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<(String, String, String), pb::Use> = BTreeMap::new();
    for r in records {
        let text = |key: &str| {
            r.payload
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let ms =
            r.ts.duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
        let resolver = r.host.clone().unwrap_or_else(|| text("resolver"));
        let key = (resolver.clone(), text("protocol"), text("process"));
        let entry = groups.entry(key.clone()).or_insert_with(|| pb::Use {
            resolver,
            protocol: key.1.clone(),
            process: key.2.clone(),
            connections: 0,
            first_ms: ms,
            last_ms: ms,
        });
        entry.connections += 1;
        entry.first_ms = entry.first_ms.min(ms);
        entry.last_ms = entry.last_ms.max(ms);
    }
    let mut items: Vec<pb::Use> = groups.into_values().collect();
    items.sort_by(|a, b| {
        (a.last_ms, &a.resolver, &a.protocol, &a.process).cmp(&(
            b.last_ms,
            &b.resolver,
            &b.protocol,
            &b.process,
        ))
    });
    pb::UseList {
        items,
        records: records.len() as u32,
        truncated: records.len() >= MAX_RECORDS,
    }
}

#[cfg(feature = "server")]
pub use server::{service, EncdnsApi};

#[cfg(feature = "server")]
mod server {
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use scribe_module_api::RecordReader;
    use tonic::{Request, Response, Status};

    use super::pb::encdns_server::{Encdns, EncdnsServer};
    use super::pb::{ListRequest, UseList};
    use super::{summarize, MAX_RECORDS};

    /// The service over the daemon's stored records.
    pub struct EncdnsApi {
        reader: Arc<dyn RecordReader>,
    }

    impl EncdnsApi {
        pub fn new(reader: Arc<dyn RecordReader>) -> Self {
            Self { reader }
        }
    }

    /// The service with the API's message size limit.
    pub fn service(reader: Arc<dyn RecordReader>) -> EncdnsServer<EncdnsApi> {
        EncdnsServer::new(EncdnsApi::new(reader))
            .max_decoding_message_size(scribe_api::limits::MAX_MESSAGE)
            .max_encoding_message_size(scribe_api::limits::MAX_MESSAGE)
    }

    #[tonic::async_trait]
    impl Encdns for EncdnsApi {
        async fn list(&self, request: Request<ListRequest>) -> Result<Response<UseList>, Status> {
            // A read call: anyone who can reach the socket, with an identity from the transport.
            scribe_api::access::caller(&request)?;
            let r = request.into_inner();
            let resolver = r.resolver.trim().trim_end_matches('.').to_ascii_lowercase();
            let since = r
                .since_ms
                .map(|ms| UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64));
            let records = self
                .reader
                .records(
                    crate::USE,
                    (!resolver.is_empty()).then_some(resolver.as_str()),
                    since,
                    MAX_RECORDS,
                )
                .await
                .map_err(Status::unavailable)?;
            Ok(Response::new(summarize(&records)))
        }
    }
}

#[cfg(feature = "client")]
pub use client::{render, run, EncdnsCommand};

#[cfg(feature = "client")]
mod client {
    use std::fmt::Write as _;
    use std::time::Duration;

    use tonic::transport::Channel;

    use super::pb::encdns_client::EncdnsClient;
    use super::pb::{ListRequest, UseList};

    /// `scribe encdns …`
    #[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
    pub enum EncdnsCommand {
        /// Programs that resolved names through encrypted DNS, per resolver and protocol
        List {
            /// Only this resolver (host name or address)
            #[arg(long)]
            resolver: Option<String>,
            /// Only from this long ago on, e.g. 7d
            #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
            since: Option<Duration>,
            /// Print JSON
            #[arg(long)]
            json: bool,
        },
    }

    fn parse_duration(s: &str) -> Result<Duration, String> {
        s.parse::<scribe_core::HumanDuration>()
            .map(Duration::from)
            .map_err(|e| e.to_string())
    }

    /// Runs `command` over `channel`; returns what to print.
    pub async fn run(command: &EncdnsCommand, channel: Channel) -> Result<String, tonic::Status> {
        let EncdnsCommand::List {
            resolver,
            since,
            json,
        } = command;
        let since_ms = since.map(|d| {
            std::time::SystemTime::now()
                .checked_sub(d)
                .unwrap_or(std::time::UNIX_EPOCH)
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64)
        });
        let list = EncdnsClient::new(channel)
            .max_decoding_message_size(scribe_api::limits::MAX_MESSAGE)
            .list(ListRequest {
                resolver: resolver.clone().unwrap_or_default(),
                since_ms,
            })
            .await?
            .into_inner();
        Ok(if *json {
            serde_json::to_string_pretty(&list).unwrap_or_default() + "\n"
        } else {
            render(&list)
        })
    }

    /// One line per resolver, protocol and program: last seen, protocol, connections, resolver,
    /// program.
    pub fn render(list: &UseList) -> String {
        if list.items.is_empty() {
            return "no encrypted DNS use stored\n".into();
        }
        let width = list
            .items
            .iter()
            .map(|u| u.resolver.len())
            .max()
            .unwrap_or(0)
            .max(8);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{:<24}  {:<8} {:>7}  {:<width$}  PROGRAM",
            "LAST SEEN", "PROTOCOL", "CONNS", "RESOLVER"
        );
        for u in &list.items {
            let process = if u.process.is_empty() {
                "(unknown)"
            } else {
                &u.process
            };
            let _ = writeln!(
                out,
                "{:<24}  {:<8} {:>7}  {:<width$}  {}",
                scribe_core::time::rfc3339_ms(u.last_ms),
                u.protocol,
                u.connections,
                u.resolver,
                process
            );
        }
        if list.truncated {
            let _ = writeln!(
                out,
                "(from the newest {} connections only; use --since or --resolver to narrow it)",
                list.records
            );
        }
        out
    }
}
