//! Elevation for control calls (ui-spec 2.4, decision 2 of section 10): a caller outside root and
//! the admin group may make a control call once the OS says yes, and scribed asks it, so no client
//! can claim to be elevated. Linux: scribed asks polkit about the calling process. macOS: the
//! client obtains the Authorization Services right and sends its external form in the request's
//! metadata ([`PROOF_KEY`]); scribed checks it without interaction. Windows: an elevated
//! `scribe.exe` (UAC) is an Administrator already; scribed only notes it in the audit record.
//!
//! What both sides share: the names, the elevation kinds written into audit records and the kinds
//! of refusal scribed attaches to a `permission denied` status ([`REFUSAL_KEY`]).

use serde::Serialize;

/// The polkit action (Linux) and the Authorization Services right (macOS) for control calls.
pub const ACTION_ID: &str = "io.github.savex.scribe.control";

/// Request metadata carrying the macOS authorization's external form (binary metadata: the key
/// ends in `-bin`).
pub const PROOF_KEY: &str = "scribe-authorization-bin";

/// Largest proof scribed reads; the macOS external form is 32 bytes.
pub const MAX_PROOF: usize = 256;

/// Metadata on a `permission denied` status saying why elevation didn't happen ([`Refusal`]).
pub const REFUSAL_KEY: &str = "scribe-elevation";

/// How the OS allowed a control call: `elevated = …` in the audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Elevation {
    /// polkit said yes (Linux).
    Polkit,
    /// The Authorization Services right was checked (macOS).
    Authorization,
    /// An Administrator whose token was elevated through UAC (Windows).
    Uac,
}

impl Elevation {
    pub fn as_str(self) -> &'static str {
        match self {
            Elevation::Polkit => "polkit",
            Elevation::Authorization => "authorization",
            Elevation::Uac => "uac",
        }
    }
}

impl std::fmt::Display for Elevation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why scribed didn't elevate a control call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// The OS said no (wrong password, a rule that says no).
    Denied,
    /// The user closed the password prompt.
    Dismissed,
    /// polkit needed a password but no authentication agent was there to ask.
    NoAgent,
    /// macOS: the call carried no authorization (or an unusable one).
    NoProof,
    /// The OS service can't be reached (no polkit, no system bus) or failed.
    Unavailable,
    /// Nobody answered the prompt in time.
    Timeout,
}

impl Refusal {
    pub const ALL: [Refusal; 6] = [
        Refusal::Denied,
        Refusal::Dismissed,
        Refusal::NoAgent,
        Refusal::NoProof,
        Refusal::Unavailable,
        Refusal::Timeout,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Denied => "denied",
            Refusal::Dismissed => "dismissed",
            Refusal::NoAgent => "no-agent",
            Refusal::NoProof => "no-proof",
            Refusal::Unavailable => "unavailable",
            Refusal::Timeout => "timeout",
        }
    }

    pub fn parse(text: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.as_str() == text)
    }

    /// Whether asking again may give another answer (a password typed, an agent started), so a
    /// client shouldn't refuse the next control call up front.
    pub fn may_retry(self) -> bool {
        !matches!(self, Refusal::Unavailable)
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The refusal kind scribed attached to `status`, if any (older daemons attach none).
pub fn refusal_of(status: &tonic::Status) -> Option<Refusal> {
    status
        .metadata()
        .get(REFUSAL_KEY)
        .and_then(|v| v.to_str().ok())
        .and_then(Refusal::parse)
}
