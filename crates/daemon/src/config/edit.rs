//! `GetConfigFile` and `CheckConfig` (ui-spec 2.7): `scribe.toml` as text for the desktop app's
//! editor, and an edited text checked with the same checks as a start or reload, without changing
//! anything. Writing is the elevated `scribe daemon config save`'s job: scribed can't write its
//! own config.

use scribe_api::config_file::{self, EditError};

use super::context;
use super::load::{parse, parse_shape, ConfigError, Source};
use super::reload::plan;
use super::resolve::{module_settings, resolve, HostFacts, Settings};
use scribe_core::platform::DefaultPaths;

/// The file as a client sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileView {
    /// Secrets as `<set>`; empty with built-in defaults.
    pub text: String,
    /// Empty with built-in defaults.
    pub path: String,
    pub fingerprint: String,
}

/// A problem with an edited text; line and column from 1, 0 when unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

/// What `CheckConfig` answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Check {
    pub problems: Vec<Problem>,
    pub applied: Vec<String>,
    pub needs_restart: Vec<String>,
    pub locked: Vec<String>,
    /// The file changed since the edit was opened.
    pub stale: bool,
}

impl Check {
    pub fn ok(&self) -> bool {
        self.problems.is_empty() && self.locked.is_empty() && !self.stale
    }
}

fn read(source: &Source) -> Result<Option<Vec<u8>>, String> {
    match source {
        Source::BuiltIn => Ok(None),
        Source::File(path) => std::fs::read(path)
            .map(Some)
            .map_err(|e| format!("cannot read {}: {e}", path.display())),
    }
}

/// The file scribed runs with, redacted.
pub fn file_view(running: &Settings) -> Result<FileView, String> {
    let Some(bytes) = read(&running.source)? else {
        return Ok(FileView::default());
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(FileView {
        text: config_file::redact(&text).map_err(|e| e.to_string())?,
        path: running.source.to_string(),
        fingerprint: config_file::fingerprint(&bytes),
    })
}

fn problem(e: ConfigError) -> Problem {
    Problem {
        line: e.line.unwrap_or(0) as u32,
        column: e.column.unwrap_or(0) as u32,
        message: e.message,
    }
}

fn edit_problem(e: EditError) -> Problem {
    let (line, column, message) = e.at();
    Problem {
        line,
        column,
        message,
    }
}

/// Checks `edited` (secrets as `<set>`), made from the file whose fingerprint is `fingerprint`.
/// Problems never quote a secret: the checks read the redacted text, and the file's secrets are
/// put back only to tell what a reload would change.
pub fn check(running: &Settings, edited: &str, fingerprint: &str) -> Result<Check, String> {
    let Some(bytes) = read(&running.source)? else {
        return Err("scribed runs with built-in defaults: there is no scribe.toml to edit".into());
    };
    let original = String::from_utf8_lossy(&bytes).into_owned();
    let mut out = Check {
        stale: config_file::fingerprint(&bytes) != fingerprint,
        ..Check::default()
    };
    let ctx = context();
    // The shape first, on the text as shown: `<set>` is no secret reference, so scribed's value
    // checks wait for the file's secrets to be put back.
    if let Err(e) = parse_shape(edited, &running.source) {
        out.problems.push(problem(e));
        return Ok(out);
    }
    let restored = match config_file::restore(edited, &original) {
        Ok(text) => text,
        Err(e) => {
            out.problems.push(edit_problem(e));
            return Ok(out);
        }
    };
    out.locked = config_file::locked_changes(&original, &restored).map_err(|e| e.to_string())?;
    let defaults = DefaultPaths::current().map_err(|e| e.to_string())?;
    // Problems from here on are about the text with the secrets back in: never quote them.
    let hidden = |e: ConfigError| Problem {
        message: config_file::scrub(&e.message, &restored),
        ..problem(e)
    };
    let config = match parse(&restored, &running.source, &ctx) {
        Ok(c) => c,
        Err(e) => {
            out.problems.push(hidden(e));
            return Ok(out);
        }
    };
    let mut new = match resolve(config, running.source.clone(), &defaults, &HostFacts) {
        Ok(s) => s,
        Err(e) => {
            out.problems.push(hidden(e));
            return Ok(out);
        }
    };
    new.modules = module_settings(&new.config, &restored, &ctx);
    new.text = restored;
    let plan = plan(running, new);
    out.applied = plan.applied.iter().map(|k| (*k).to_owned()).collect();
    out.needs_restart = plan.needs_restart.iter().map(|k| (*k).to_owned()).collect();
    Ok(out)
}
