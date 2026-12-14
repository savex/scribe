//! The list of DNS-over-HTTPS resolver names: a built-in list of public resolvers plus names from
//! the config and a file. An entry covers its subdomains (`dns.nextdns.io` also matches
//! `abc123.dns.nextdns.io`), like threat lists of the `domains` format.

use std::collections::BTreeSet;

use scribe_enrich::tls::valid_host;

/// Public DNS-over-HTTPS endpoints, by host name. Only names that serve DoH and nothing else, so a
/// match means encrypted DNS and not, say, the provider's web site.
pub const BUILTIN: &[&str] = &[
    "cloudflare-dns.com",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "dns.alidns.com",
    "dns.google",
    "dns.mullvad.net",
    "dns.nextdns.io",
    "dns.quad9.net",
    "dns.switch.ch",
    "dns0.eu",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "dns9.quad9.net",
    "doh.applied-privacy.net",
    "doh.cleanbrowsing.org",
    "doh.dns.sb",
    "doh.familyshield.opendns.com",
    "doh.libredns.gr",
    "doh.mullvad.net",
    "doh.opendns.com",
    "doh.pub",
    "family.adguard-dns.com",
    "freedns.controld.com",
    "one.one.one.one",
    "unfiltered.adguard-dns.com",
];

/// Resolver names, matched by suffix at a label boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverList {
    names: BTreeSet<String>,
}

impl ResolverList {
    pub fn new<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list = Self::default();
        for n in names {
            list.add(n.as_ref());
        }
        list
    }

    /// Adds `name` if it is a valid host name; returns whether it was.
    pub fn add(&mut self, name: &str) -> bool {
        match valid_host(name.trim().as_bytes()) {
            Some(n) => {
                self.names.insert(n);
                true
            }
            None => false,
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The list entry `host` falls under, if any.
    pub fn matching(&self, host: &str) -> Option<&str> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut at = 0;
        loop {
            let suffix = &host[at..];
            if let Some(n) = self.names.get(suffix) {
                return Some(n);
            }
            at += suffix.find('.')? + 1;
        }
    }
}

/// Reads a resolver file: one name per line, `#` starts a comment, blank lines ignored. Returns
/// the list and the number of lines that weren't a valid host name (skipped).
pub fn parse_file(text: &str) -> (ResolverList, usize) {
    let mut list = ResolverList::default();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if !list.add(line) {
            skipped += 1;
        }
    }
    (list, skipped)
}
