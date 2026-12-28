//! Live view tier B (ui-spec 2.6 items 8–9, phase 16 step 5c): a program's hosts in place on
//! Programs (`→` / `←`) and hosts folded by domain (`g`), in `scribe-ui-core` for both UIs.

use std::collections::BTreeSet;
use std::time::Duration;

use scribe_core::Clock;

use scribe_api::pb;
use scribe_ui_core::action::Action;
use scribe_ui_core::driver::Request;
use scribe_ui_core::group::{self, Row};
use scribe_ui_core::live::SortBy;
use scribe_ui_core::ui::{Key, Page, TREE_HOSTS};
use scribe_ui_core::view::{HostRow, PageView};

use crate::live::{acts, Live};

const FIREFOX: &str = "/usr/lib/firefox/firefox";

fn host(name: &str, conns: u64, last_seen_ms: i64) -> pb::Host {
    pb::Host {
        name: name.into(),
        on_list: true,
        conn_count: conns,
        bytes_out: conns * 100,
        last_seen_ms,
        first_seen_ms: last_seen_ms - 1_000,
        tls_seen: true,
        ..Default::default()
    }
}

fn tree_requests(requests: &[Request]) -> Vec<pb::ListHostsRequest> {
    requests
        .iter()
        .filter_map(|r| match r {
            Request::Hosts(h) if !h.process.is_empty() => Some(h.clone()),
            _ => None,
        })
        .collect()
}

impl Live {
    /// Moves the Programs cursor onto `path`.
    fn select_program(&mut self, path: &str) {
        self.key(Key::Home);
        for _ in 0..20 {
            let page = self.programs();
            if page.rows.iter().any(|r| r.selected && r.path == path) {
                return;
            }
            self.key(Key::Down);
        }
        panic!("no program {path}");
    }

    fn rows(&self) -> Vec<HostRow> {
        self.hosts().rows.into_iter().flatten().collect()
    }

    fn row(&self, name: &str) -> HostRow {
        self.rows()
            .into_iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no row {name}: {:?}", self.names()))
    }

    /// Moves the Hosts cursor onto the row named `name`.
    fn select_row(&mut self, name: &str) {
        self.key(Key::Home);
        for _ in 0..20 {
            if self.selected() == name {
                return;
            }
            self.key(Key::Down);
        }
        panic!("no row {name}");
    }
}

// ------------------------------------------------------------------------- domains (item 9)

#[test]
fn a_host_folds_under_its_registrable_domain_and_addresses_stay_as_they_are() {
    for (name, domain) in [
        ("api.example.com", "example.com"),
        ("example.com", "example.com"),
        ("A.B.Example.COM.", "example.com"),
        ("www.example.co.uk", "example.co.uk"),
        ("cdn.example.net", "example.net"),
        ("198.51.100.7", "198.51.100.7"),
        ("2001:db8::1", "2001:db8::1"),
        ("printer", "printer"),
    ] {
        assert_eq!(group::domain_of(name), domain, "{name}");
    }
}

#[test]
fn a_group_adds_its_hosts_up_and_a_lone_host_stays_a_host() {
    let mut api = host("api.example.com", 10, 5_000);
    api.plaintext_seen = true;
    api.processes = vec!["/usr/bin/curl".into()];
    let mut docs = host("docs.example.com", 4, 9_000);
    docs.on_list = false;
    docs.processes = vec!["/usr/bin/curl".into(), "/usr/bin/wget".into()];
    let lone = host("cdn.example.net", 50, 1_000);
    let open = BTreeSet::new();
    let folded = group::fold(vec![api, docs, lone], &open, SortBy::Connections, false);
    assert_eq!(
        folded.rows.len(),
        2,
        "one group, one host: {:?}",
        folded.rows
    );
    assert_eq!(
        folded.hosts[0].name, "cdn.example.net",
        "50 connections first"
    );
    assert_eq!(folded.rows[0], Row::Host);
    let g = &folded.hosts[1];
    assert_eq!(
        (g.name.as_str(), g.conn_count, g.bytes_out),
        ("example.com", 14, 1_400)
    );
    assert_eq!((g.first_seen_ms, g.last_seen_ms), (4_000, 9_000));
    assert!(!g.on_list, "on the baseline only when every host is");
    assert!(g.plaintext_seen && g.tls_seen);
    assert_eq!(g.processes, ["/usr/bin/curl", "/usr/bin/wget"]);
    assert_eq!(
        folded.hosts_of(1),
        ["api.example.com", "docs.example.com"],
        "most connections first"
    );

    let open: BTreeSet<String> = ["example.com".to_owned()].into();
    let folded = group::fold(folded_source(), &open, SortBy::Name, true);
    let names: Vec<&str> = folded.hosts.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "example.com",
            "docs.example.com",
            "api.example.com",
            "cdn.example.net"
        ],
        "reversed by name, members after their open group"
    );
    assert!(matches!(&folded.rows[1], Row::Member { domain } if domain == "example.com"));
}

fn folded_source() -> Vec<pb::Host> {
    vec![
        host("api.example.com", 10, 5_000),
        host("docs.example.com", 4, 9_000),
        host("cdn.example.net", 50, 1_000),
    ]
}

#[test]
fn g_folds_the_host_list_by_domain_and_enter_or_arrows_open_and_close_a_group() {
    let mut s = Live::new("typical");
    s.switch('g', 1);
    assert!(s.ui.settings().domains());
    let page = s.hosts();
    assert!(page.domains);
    assert!(
        page.footer.contains("by domain (g: back to single hosts)"),
        "{}",
        page.footer
    );
    assert_eq!(
        s.names().len(),
        3,
        "example.com (3 hosts), example.net's host, the address: {:?}",
        s.names()
    );
    let g = s.row("example.com");
    assert_eq!((g.group, g.open, g.depth), (Some(3), false, 0));
    let sum: u64 = s
        .daemon
        .hosts
        .iter()
        .filter(|h| h.name.ends_with(".example.com"))
        .map(|h| h.conn_count)
        .sum();
    assert_eq!(g.conns, scribe_ui_core::format::number(sum));
    assert!(
        g.flags.contains(&"alert".to_owned()),
        "plain.example.com has an open alert"
    );
    assert!(s.row("198.51.100.7").group.is_none());

    s.select_row("example.com");
    s.key(Key::Enter);
    assert!(s.row("example.com").open);
    assert_eq!(s.names().len(), 6);
    assert_eq!(s.row("docs.example.com").depth, 1);
    s.key(Key::Right);
    assert_eq!(
        s.row(&s.selected()).depth,
        1,
        "→ on an open group steps into it"
    );
    s.key(Key::Left);
    assert_eq!(
        s.selected(),
        "example.com",
        "← on a member closes its group"
    );
    assert!(!s.row("example.com").open);
    s.key(Key::Right);
    assert!(s.row("example.com").open);
    s.key(Key::Left);
    assert!(!s.row("example.com").open, "← closes it again");

    // The list's own hosts still open their details.
    s.select_row("198.51.100.7");
    s.key(Key::Enter);
    let detail = s.hosts().detail;
    assert!(detail.is_some(), "a lone host opens as before");
}

#[test]
fn a_groups_hosts_are_marked_together_and_b_on_a_group_asks_once_for_all_of_them() {
    let mut s = Live::new("typical");
    s.switch('g', 1);
    s.select_row("example.com");
    let requests = s.key(Key::Char('b'));
    assert!(acts(&requests).is_empty(), "asked first");
    let question = s.ui.screen().status_bar.confirm.unwrap();
    assert!(
        question.contains("add to the baseline the 3 hosts of example.com"),
        "{question}"
    );
    let requests = s.key(Key::Enter);
    let actions = acts(&requests);
    assert_eq!(actions.len(), 1, "one audited call");
    let Action::BaselineAdd { hosts } = &actions[0] else {
        panic!("{actions:?}")
    };
    assert_eq!(hosts.len(), 3);

    s.select_row("example.com");
    s.key(Key::Char(' '));
    assert_eq!(s.hosts().marked, 3, "Space marks the group's hosts");
    assert!(s.row("example.com").marked);
    s.select_row("example.com");
    s.key(Key::Char(' '));
    assert_eq!(s.hosts().marked, 0, "and again unmarks them");
}

#[test]
fn a_groups_rate_and_trend_come_from_its_added_up_counters() {
    let mut s = Live::new("typical");
    s.switch('g', 1);
    s.switch('d', 1);
    s.poll(2);
    s.bump("api.example.com", 4, 1_000);
    s.bump("docs.example.com", 2, 1_000);
    s.poll(2);
    let g = s.row("example.com");
    assert_eq!(g.conns_rate, "3.0", "6 connections in 2 s");
    assert!(!g.trend_values.is_empty());
}

#[test]
fn domains_and_active_only_go_together_and_a_full_read_is_said_in_the_footer() {
    let mut s = Live::new("typical");
    s.switch('g', 1);
    s.switch('x', 1);
    s.poll(2);
    s.bump("api.example.com", 1, 10);
    s.bump("docs.example.com", 1, 10);
    s.poll(2);
    assert_eq!(s.names(), ["example.com"], "only the active hosts, folded");
    assert_eq!(s.row("example.com").group, Some(2));

    let mut s = Live::new("many-hosts");
    s.switch('g', 1);
    let footer = s.hosts().footer;
    assert!(footer.contains("the first 2000 hosts"), "{footer}");
}

// ---------------------------------------------------------------------------- tree (item 8)

#[test]
fn right_opens_a_programs_hosts_in_place_and_left_closes_them() {
    let mut s = Live::new("typical");
    s.go(Page::Programs);
    s.select_program(FIREFOX);
    let requests = s.ui.key(Key::Right);
    let reads = tree_requests(&requests);
    assert_eq!(reads.len(), 1, "{requests:?}");
    assert_eq!(
        (reads[0].process.as_str(), reads[0].limit),
        (FIREFOX, TREE_HOSTS)
    );
    let row = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.path == FIREFOX)
        .unwrap();
    assert!(row.open && row.tree_loading, "open and being read");
    s.serve(requests);
    let page = s.programs();
    let row = page.rows.iter().find(|r| r.path == FIREFOX).unwrap();
    assert!(!row.tree_loading);
    let names: Vec<&str> = row.tree.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"api.example.com") && names.contains(&"docs.example.com"));
    assert!(row.tree.iter().all(|h| h.depth == 1));
    assert!(row.tree_more.is_none());

    // → again (or ↓) steps into the hosts; Enter opens one; ← closes the tree.
    s.key(Key::Right);
    let page = s.programs();
    let row = page.rows.iter().find(|r| r.path == FIREFOX).unwrap();
    assert!(!row.selected && row.tree[0].selected);
    assert_eq!(page.selected, Some(row.tree[0].index as usize));
    let first = row.tree[0].name.clone();
    s.key(Key::Left);
    let row = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.path == FIREFOX)
        .unwrap();
    assert!(!row.open && row.tree.is_empty() && row.selected);

    s.key(Key::Right);
    s.key(Key::Down);
    s.key(Key::Enter);
    match s.ui.screen().page {
        PageView::Hosts(p) => {
            let detail = p.detail.expect("the host's details");
            assert_eq!(detail.name, first);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_click_on_a_tree_row_selects_it_and_a_refresh_reads_open_trees_again() {
    let mut s = Live::new("typical");
    s.go(Page::Programs);
    s.select_program(FIREFOX);
    s.key(Key::Right);
    let row = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.path == FIREFOX)
        .unwrap();
    let index = row.tree[1].index;
    s.ui.click_row(index);
    let row = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.path == FIREFOX)
        .unwrap();
    assert!(row.tree[1].selected);

    s.clock.advance(Duration::from_secs(2));
    let status = s.daemon.status.clone();
    let requests = s.ui.event(scribe_ui_core::data::Event::Status(
        Box::new(status),
        s.clock.now(),
    ));
    assert_eq!(tree_requests(&requests).len(), 1, "{requests:?}");
}

#[test]
fn a_tree_lists_its_first_hosts_and_says_how_many_more_there_are() {
    let mut s = Live::new("typical");
    let now = s.now_ms();
    for i in 0..TREE_HOSTS + 7 {
        let mut h = host(&format!("h{i}.example.net"), 1 + i, now);
        h.processes = vec![FIREFOX.into()];
        s.daemon.hosts.push(h);
    }
    s.go(Page::Programs);
    s.select_program(FIREFOX);
    s.key(Key::Right);
    let row = s
        .programs()
        .rows
        .into_iter()
        .find(|r| r.path == FIREFOX)
        .unwrap();
    assert_eq!(row.tree.len() as u64, TREE_HOSTS);
    assert_eq!(
        row.tree_more.as_deref(),
        Some("+9 more · Enter: all of them")
    );
}

#[test]
fn the_arrows_are_on_the_keys_page() {
    let s = Live::new("typical");
    let mut s = s;
    s.go(Page::Keys);
    let PageView::Keys(keys) = s.ui.screen().page else {
        panic!()
    };
    assert!(
        keys.keys.iter().any(|(k, _)| k == "→ / ←"),
        "{:?}",
        keys.keys
    );
    assert!(
        keys.switches.iter().any(|sw| sw.key == "g"),
        "the group switch is listed"
    );
}
