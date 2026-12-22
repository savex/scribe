//! `scribe.toml` edited as text from a client (ui-spec 2.7): what the desktop app's Settings shows,
//! what it may change, and how an edited text becomes the file again.
//!
//! - [`redact`] shows the file with every secret as `<set>` (the text `GetConfigFile` returns).
//! - [`restore`] puts the file's own values back where the edited text still says `<set>`, so a
//!   saved edit never writes `<set>` over a secret and a client never sees one.
//! - [`locked_changes`] lists the edits a client may not make ([`LOCKED`]): those are made in the
//!   file itself, with scribed stopped.
//! - [`set_module`] turns one module on or off in `[modules] enabled`, keeping the rest of the file.
//!
//! Comments, order and spacing are kept (`toml_edit`). scribed checks the result with its own
//! config checks; the elevated `scribe daemon config save` writes it.

use std::collections::BTreeMap;

use toml_edit::{DocumentMut, Item, Table, Value};

/// What a redacted value shows.
pub const REDACTED: &str = "<set>";

/// Keys whose values are secrets or secret references (webhook `secret`, Postgres `credentials`
/// and `client_key`), and names modules may use for theirs.
pub const SECRET_KEYS: [&str; 6] = [
    "secret",
    "credentials",
    "client_key",
    "password",
    "token",
    "api_key",
];

/// Settings a client may not change ([`locked_changes`]): where scribed keeps and reads its data,
/// who it runs as, who may call it, where its history and logs go, and every secret or secret
/// reference. A pattern covers everything under it; `*` is one array entry. Change these in the
/// file itself with scribed stopped.
pub const LOCKED: [&str; 16] = [
    "data_dir",
    "daemon.user",
    "api",
    "storage.state",
    "storage.spool.dir",
    "storage.sinks.*.kind",
    "storage.sinks.*.path",
    "storage.sinks.*.url",
    "storage.sinks.*.sslmode",
    "storage.sinks.*.ca",
    "storage.sinks.*.client_cert",
    "storage.sinks.*.name",
    "log.file",
    "log.output",
    // Secrets and secret references, wherever they are (`**.` = any depth).
    "**.secret",
    "**.<secret>",
];

/// The note above the editor, and in `config/scribe.toml`.
pub const EDIT_NOTE: &str = "Changed here: mode, profile, policy, modules and their settings, \
     sensor, alerts (webhook addresses included), hibernation, cache and buffer sizes, spool size, \
     retention and log level. Changed only in the file itself, with scribed stopped: data_dir, \
     [daemon] user, everything in [api], [storage.state], the spool folder, each sink's kind, \
     name, path, URL and TLS settings, the log file and output, and secrets and secret references.";

/// SHA-256 of the file's bytes, in hex: an edit is saved only over the text it was made from.
pub fn fingerprint(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Why an edited text can't be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    /// Not TOML, or not the shape scribe.toml needs; `line` and `column` count from 1 (0: none).
    #[error("{}", position(*line, *column, message))]
    Syntax {
        message: String,
        line: u32,
        column: u32,
    },
    /// `<set>` where the file has no value to put back.
    #[error("{0} says <set> but scribe.toml has no value there: type the value or a reference")]
    NoSavedValue(String),
}

fn position(line: u32, column: u32, message: &str) -> String {
    if line == 0 {
        message.to_owned()
    } else {
        format!("line {line}, column {column}: {message}")
    }
}

impl EditError {
    fn shape(message: impl Into<String>) -> Self {
        EditError::Syntax {
            message: message.into(),
            line: 0,
            column: 0,
        }
    }

    /// The line and column (from 1; 0 when not known) and the message without them.
    pub fn at(&self) -> (u32, u32, String) {
        match self {
            EditError::Syntax {
                message,
                line,
                column,
            } => (*line, *column, message.clone()),
            other => (0, 0, other.to_string()),
        }
    }
}

/// `text` with every secret, secret reference and URL password as `<set>`.
pub fn redact(text: &str) -> Result<String, EditError> {
    let mut doc = parse(text)?;
    redact_table(doc.as_table_mut());
    Ok(doc.to_string())
}

/// `edited` with the values of `original` back wherever `edited` still shows them redacted.
pub fn restore(edited: &str, original: &str) -> Result<String, EditError> {
    let mut doc = parse(edited)?;
    let saved = leaves(&parse(original)?);
    let mut missing = None;
    restore_table(doc.as_table_mut(), "", &saved, &mut missing);
    match missing {
        Some(path) => Err(EditError::NoSavedValue(path)),
        None => Ok(doc.to_string()),
    }
}

/// Every setting `new` changes, added or removed, as key paths in order.
pub fn changed_paths(original: &str, new: &str) -> Result<Vec<String>, EditError> {
    let (old, new) = (leaves(&parse(original)?), leaves(&parse(new)?));
    let mut changed: Vec<String> = old
        .keys()
        .chain(new.keys())
        .filter(|path| old.get(*path).map(repr) != new.get(*path).map(repr))
        .cloned()
        .collect();
    changed.sort();
    changed.dedup();
    Ok(changed)
}

/// The settings `new` changes that a client may not change ([`LOCKED`]), as key paths.
pub fn locked_changes(original: &str, new: &str) -> Result<Vec<String>, EditError> {
    let mut changed = changed_paths(original, new)?;
    changed.retain(|path| is_locked(path));
    Ok(changed)
}

/// `text` with `module` added to (`on`) or taken from `[modules] enabled`. `current` is the list
/// scribed runs with: the starting point when the file doesn't set one (the built-in default).
pub fn set_module(
    text: &str,
    current: &[String],
    module: &str,
    on: bool,
) -> Result<String, EditError> {
    let mut doc = parse(text)?;
    let modules = doc
        .entry("modules")
        .or_insert_with(|| Item::Table(Table::new()))
        .as_table_like_mut()
        .ok_or_else(|| EditError::shape("modules is not a table"))?;
    let mut list: Vec<String> = match modules.get("enabled").and_then(Item::as_array) {
        Some(a) => a
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        None => current.to_vec(),
    };
    list.retain(|id| id != module);
    if on {
        list.push(module.to_owned());
    }
    match modules.get_mut("enabled").and_then(Item::as_array_mut) {
        Some(array) => {
            // Keep the line's comment: replace the entries, not the array.
            array.clear();
            list.iter().for_each(|id| array.push(id.as_str()));
            array.fmt();
        }
        None => {
            let array: toml_edit::Array = list.iter().map(String::as_str).collect();
            modules.insert("enabled", Item::Value(Value::Array(array)));
        }
    }
    Ok(doc.to_string())
}

/// Whether a key path (`storage.sinks.[local-history].path`) is one a client may not change.
pub fn is_locked(path: &str) -> bool {
    let segments: Vec<&str> = split(path);
    let last = segments.last().copied().unwrap_or_default();
    LOCKED.iter().any(|pattern| match *pattern {
        "**.secret" => last == "secret",
        "**.<secret>" => SECRET_KEYS.contains(&last),
        pattern => {
            let p: Vec<&str> = pattern.split('.').collect();
            p.len() <= segments.len()
                && p.iter()
                    .zip(&segments)
                    .all(|(p, s)| *p == "*" && s.starts_with('[') || p == s)
        }
    })
}

fn parse(text: &str) -> Result<DocumentMut, EditError> {
    text.parse::<DocumentMut>().map_err(|e| {
        let (line, column) = match e.span() {
            Some(span) => {
                let before = &text[..span.start.min(text.len())];
                let line = before.matches('\n').count() + 1;
                let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
                (line as u32, column as u32)
            }
            None => (0, 0),
        };
        EditError::Syntax {
            message: e.message().trim().to_owned(),
            line,
            column,
        }
    })
}

/// Path segments; an array entry `[name]` stays one segment even if the name has dots.
fn split(path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut depth) = (0, 0);
    for (i, c) in path.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            '.' if depth == 0 => {
                out.push(&path[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&path[start..]);
    out
}

/// An array-of-tables entry's segment: `[<name>]` when it has a name (entries are matched by
/// name, so reordering them keeps each one's secrets), else `[<index>]`.
fn entry_segment(table: &Table, index: usize) -> String {
    match table.get("name").and_then(Item::as_str) {
        Some(name) => format!("[{name}]"),
        None => format!("[{index}]"),
    }
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

/// Every value in the document by key path; an inline array is one value.
/// `message` with every secret, secret reference and URL password that `text` holds replaced by
/// `<set>`, for errors about a text whose secrets were put back ([`restore`]).
pub fn scrub(message: &str, text: &str) -> String {
    let Ok(doc) = parse(text) else {
        return message.to_owned();
    };
    let mut out = message.to_owned();
    for (path, value) in leaves(&doc) {
        let Some(v) = value.as_str() else { continue };
        let last = split(&path).last().copied().unwrap_or_default();
        if SECRET_KEYS.contains(&last) && !v.is_empty() && v != REDACTED {
            out = out.replace(v, REDACTED);
        } else if let Some(shown) = redact_url(v) {
            out = out.replace(v, &shown);
        }
    }
    out
}

fn leaves(doc: &DocumentMut) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    collect(doc.as_table(), "", &mut out);
    out
}

fn collect(table: &Table, prefix: &str, out: &mut BTreeMap<String, Value>) {
    for (key, item) in table.iter() {
        let path = join(prefix, key);
        collect_item(item, &path, out);
    }
}

fn collect_item(item: &Item, path: &str, out: &mut BTreeMap<String, Value>) {
    match item {
        Item::Table(t) => collect(t, path, out),
        Item::ArrayOfTables(a) => {
            for (i, t) in a.iter().enumerate() {
                collect(t, &join(path, &entry_segment(t, i)), out);
            }
        }
        Item::Value(Value::InlineTable(t)) => {
            for (key, value) in t.iter() {
                collect_item(&Item::Value(value.clone()), &join(path, key), out);
            }
        }
        Item::Value(v) => {
            out.insert(path.to_owned(), v.clone());
        }
        Item::None => {}
    }
}

/// A value without its spacing and comments, to compare.
fn repr(value: &Value) -> String {
    let mut v = value.clone();
    v.decor_mut().clear();
    v.to_string()
}

fn is_secret(key: &str, value: &Value) -> bool {
    SECRET_KEYS.contains(&key) && value.as_str().is_some_and(|s| !s.is_empty())
}

/// Replaces a string's content, keeping its spacing and comment.
fn set_string(value: &mut Value, s: &str) {
    let decor = value.decor().clone();
    *value = Value::from(s);
    *value.decor_mut() = decor;
}

fn redact_table(table: &mut Table) {
    for (key, item) in table.iter_mut() {
        let key = key.get().to_owned();
        redact_item(&key, item);
    }
}

fn redact_item(key: &str, item: &mut Item) {
    match item {
        Item::Table(t) => redact_table(t),
        Item::ArrayOfTables(a) => a.iter_mut().for_each(redact_table),
        Item::Value(v) => redact_value(key, v),
        Item::None => {}
    }
}

fn redact_value(key: &str, value: &mut Value) {
    if is_secret(key, value) {
        set_string(value, REDACTED);
        return;
    }
    match value {
        Value::InlineTable(t) => {
            for (k, v) in t.iter_mut() {
                let k = k.get().to_owned();
                redact_value(&k, v);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| redact_value("", v)),
        Value::String(s) => {
            if let Some(clean) = redact_url(s.value()) {
                set_string(value, &clean);
            }
        }
        _ => {}
    }
}

fn restore_table(
    table: &mut Table,
    prefix: &str,
    saved: &BTreeMap<String, Value>,
    missing: &mut Option<String>,
) {
    for (key, item) in table.iter_mut() {
        let path = join(prefix, key.get());
        match item {
            Item::Table(t) => restore_table(t, &path, saved, missing),
            Item::ArrayOfTables(a) => {
                for (i, t) in a.iter_mut().enumerate() {
                    let entry = join(&path, &entry_segment(t, i));
                    restore_table(t, &entry, saved, missing);
                }
            }
            Item::Value(v) => restore_value(v, &path, saved, missing),
            Item::None => {}
        }
    }
}

fn restore_value(
    value: &mut Value,
    path: &str,
    saved: &BTreeMap<String, Value>,
    missing: &mut Option<String>,
) {
    if let Value::InlineTable(t) = value {
        for (k, v) in t.iter_mut() {
            let p = join(path, k.get());
            restore_value(v, &p, saved, missing);
        }
        return;
    }
    let Some(s) = value.as_str() else { return };
    let original = saved.get(path).and_then(Value::as_str);
    if s == REDACTED {
        match original {
            Some(o) if !o.is_empty() && o != REDACTED => set_string(value, o),
            _ => {
                missing.get_or_insert_with(|| path.to_owned());
            }
        }
    } else if s.contains(&format!(":{REDACTED}@")) {
        match original.filter(|o| redact_url(o).as_deref() == Some(s)) {
            Some(o) => set_string(value, o),
            None => {
                missing.get_or_insert_with(|| path.to_owned());
            }
        }
    }
}

/// `scheme://user:<set>@rest` for a URL carrying a password; `None` for anything else.
pub fn redact_url(s: &str) -> Option<String> {
    let (scheme, rest) = s.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let (userinfo, host) = authority.rsplit_once('@')?;
    let (user, password) = userinfo.split_once(':')?;
    (!password.is_empty()).then(|| format!("{scheme}://{user}:{REDACTED}@{host}{tail}"))
}

/// `CheckConfig` without scribed's config checks: TOML syntax, locked settings and the
/// fingerprint; each changed section applies, a changed module list needs a restart. What the
/// mock and replayed daemons of the tests answer (`file` is their `GetConfigFile`).
pub fn offline_check(
    file: &crate::pb::ConfigFile,
    toml: &str,
    fingerprint: &str,
) -> crate::pb::ConfigCheck {
    let mut check = crate::pb::ConfigCheck {
        stale: fingerprint != file.fingerprint,
        ..Default::default()
    };
    match (
        changed_paths(&file.toml, toml),
        locked_changes(&file.toml, toml),
    ) {
        (Ok(changed), Ok(locked)) => {
            for path in changed {
                if path == "modules.enabled" {
                    check.needs_restart.push(path);
                } else {
                    let section = path.split('.').next().unwrap_or_default().to_owned();
                    if !check.applied.contains(&section) {
                        check.applied.push(section);
                    }
                }
            }
            check.locked = locked;
        }
        (Err(e), _) | (_, Err(e)) => {
            let (line, column, message) = e.at();
            check.problems.push(crate::pb::ConfigProblem {
                line,
                column,
                message,
            })
        }
    }
    check.ok = check.problems.is_empty() && check.locked.is_empty() && !check.stale;
    check
}
