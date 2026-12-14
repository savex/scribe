//! The resolver list: built-in names, suffix matching, the resolver file format.

use scribe_module_encdns::resolvers::{parse_file, BUILTIN};
use scribe_module_encdns::ResolverList;

#[test]
fn entries_match_themselves_and_subdomains_only() {
    let list = ResolverList::new(["dns.example.net"]);
    assert_eq!(list.matching("dns.example.net"), Some("dns.example.net"));
    assert_eq!(
        list.matching("A1B2.DNS.example.net."),
        Some("dns.example.net")
    );
    assert_eq!(list.matching("xdns.example.net"), None);
    assert_eq!(list.matching("example.net"), None);
    assert_eq!(list.matching(""), None);
}

#[test]
fn invalid_names_are_refused() {
    let mut list = ResolverList::default();
    assert!(!list.add(""));
    assert!(!list.add("dns..example.net"));
    assert!(!list.add("https://dns.example.net/dns-query"));
    assert!(list.add(" Dns.Example.NET. "));
    assert_eq!(list.names().collect::<Vec<_>>(), ["dns.example.net"]);
}

#[test]
fn the_builtin_list_is_valid_and_has_no_overlaps() {
    let list = ResolverList::new(BUILTIN);
    assert_eq!(
        list.len(),
        BUILTIN.len(),
        "every built-in name is a valid host name, once"
    );
    for name in BUILTIN {
        let parent = name.split_once('.').map(|(_, p)| p).unwrap_or_default();
        assert_ne!(
            list.matching(parent),
            Some(*name),
            "{name}: a parent domain must not match"
        );
    }
}

#[test]
fn file_lines_are_names_with_comments_and_bad_lines_are_counted() {
    let (list, skipped) = parse_file(
        "# my resolvers\n\ndoh.example.net\n  dns.example.com  # office\nnot a name\nhttps://x.example.com/\n",
    );
    assert_eq!(
        list.names().collect::<Vec<_>>(),
        ["dns.example.com", "doh.example.net"]
    );
    assert_eq!(skipped, 2);
}
