//! Who is calling, and what they may do (specs 6.3, 12.1.1).
//!
//! The identity comes from the OS once per connection (`SO_PEERCRED` / `getpeereid` on Unix, the
//! pipe client token on Windows) and is attached to every request on it; identity fields inside
//! messages are never trusted.
//!
//! A control call from a caller outside root and the admin group goes to the [`Authoriser`] the
//! daemon was given (polkit, Authorization Services; ui-spec 2.4): allowed only when the OS says
//! yes, and the [`Grant`] then names how ([`Elevation`]) for the audit record.

use std::future::Future;
use std::pin::Pin;

use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Code, Request, Status};

pub use crate::elevation::{Elevation, Refusal};
use crate::elevation::{MAX_PROOF, PROOF_KEY, REFUSAL_KEY};

/// The OS identity of the process on the other end of a connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// User name, or the numeric id when it has none.
    pub user: String,
    pub uid: Option<u32>,
    pub pid: Option<i32>,
    /// root on Unix, an Administrator or SYSTEM on Windows.
    pub privileged: bool,
    /// Names of the user's groups, the primary one included.
    pub groups: Vec<String>,
    /// Linux: the process's start time (`/proc/<pid>/stat` field 22, clock ticks since boot),
    /// read when it connected. With the pid it names the process for polkit, so a pid reused by
    /// another process doesn't match.
    pub start_time: Option<u64>,
    /// Windows: the token was elevated through UAC (`TokenElevationTypeFull`).
    pub uac: bool,
}

impl Caller {
    /// How the caller appears in logs and `audit` events, e.g. `alice (uid 1000, pid 4242)`.
    pub fn describe(&self) -> String {
        self.describe_elevated(None)
    }

    /// [`describe`](Self::describe) with how the call was elevated, e.g.
    /// `alice (uid 1000, pid 4242, elevated=polkit)`.
    pub fn describe_elevated(&self, elevated: Option<Elevation>) -> String {
        let mut ids = Vec::new();
        if let Some(uid) = self.uid {
            ids.push(format!("uid {uid}"));
        }
        if let Some(pid) = self.pid {
            ids.push(format!("pid {pid}"));
        }
        if let Some(e) = elevated {
            ids.push(format!("elevated={e}"));
        }
        if ids.is_empty() {
            self.user.clone()
        } else {
            format!("{} ({})", self.user, ids.join(", "))
        }
    }
}

/// What a call needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Status, health, hosts, processes, alerts, baseline, export, modules, config.
    Read,
    /// Reset, hibernate, wakeup, mode, acknowledge, baseline edits.
    Control,
}

/// The OS's answer about a control call from a caller outside root and the admin group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed(Elevation),
    /// Refused: the kind (sent to the client) and the reason, worded to follow "… and ".
    Refused(Refusal, String),
}

/// What [`Authoriser::authorise`] returns.
pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = Verdict> + Send + 'a>>;

/// Asks the OS whether `caller` may make a control call (polkit on Linux, Authorization Services
/// on macOS; tests use fakes). Only asked for callers outside root and the admin group.
pub trait Authoriser: Send + Sync {
    /// `proof` is the request's [`PROOF_KEY`] metadata (the macOS external form), at most
    /// [`MAX_PROOF`] bytes; polkit needs none. May wait for a password prompt.
    fn authorise<'a>(&'a self, caller: &'a Caller, proof: Option<&'a [u8]>) -> AuthFuture<'a>;
}

/// A call the policy let through: who made it and, for a control call, how it was elevated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant<'r> {
    pub caller: &'r Caller,
    pub elevated: Option<Elevation>,
}

impl Grant<'_> {
    /// The caller as logs and audit records name it, with `elevated=…` when it was.
    pub fn describe(&self) -> String {
        self.caller.describe_elevated(self.elevated)
    }
}

/// Which callers may make control calls. Read calls are open to everyone who can open the socket:
/// the socket's directory (`root:scribe`, `0750`) decides that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Group whose members may make control calls besides root / Administrators.
    pub admin_group: String,
}

/// Default admin group (specs 6.3; name Proposed).
pub const ADMIN_GROUP: &str = "scribe-admin";

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            admin_group: ADMIN_GROUP.to_owned(),
        }
    }
}

impl AccessPolicy {
    pub fn allows(&self, caller: &Caller, access: Access) -> bool {
        match access {
            Access::Read => true,
            Access::Control => caller.privileged || caller.groups.contains(&self.admin_group),
        }
    }

    /// [`check`](Self::check), asking `authoriser` about a control call from a caller outside
    /// root and the admin group. Root and admin-group members are never asked (a Windows caller
    /// elevated through UAC is granted with [`Elevation::Uac`]); without an authoriser such a
    /// caller is refused as by `check`. A refusal is `permission denied` with the
    /// [`REFUSAL_KEY`] metadata saying why.
    pub async fn authorise<'r, T>(
        &self,
        request: &'r Request<T>,
        access: Access,
        authoriser: Option<&dyn Authoriser>,
    ) -> Result<Grant<'r>, Status> {
        let caller = caller(request)?;
        if self.allows(caller, access) {
            let elevated = (access == Access::Control && caller.uac).then_some(Elevation::Uac);
            return Ok(Grant { caller, elevated });
        }
        let Some(authoriser) = authoriser else {
            return Err(self.not_admin(caller));
        };
        let proof = request
            .metadata()
            .get_bin(PROOF_KEY)
            .and_then(|v| v.to_bytes().ok());
        let verdict = match proof.as_deref() {
            Some(p) if p.len() > MAX_PROOF => Verdict::Refused(
                Refusal::NoProof,
                format!("the authorization sent is too large ({} bytes)", p.len()),
            ),
            p => authoriser.authorise(caller, p).await,
        };
        match verdict {
            Verdict::Allowed(e) => Ok(Grant {
                caller,
                elevated: Some(e),
            }),
            Verdict::Refused(kind, why) => {
                let mut metadata = MetadataMap::new();
                metadata.insert(REFUSAL_KEY, MetadataValue::from_static(kind.as_str()));
                Err(Status::with_metadata(
                    Code::PermissionDenied,
                    format!(
                        "permission denied: {} is not root and not in the {} group, and {why}",
                        caller.user, self.admin_group
                    ),
                    metadata,
                ))
            }
        }
    }

    fn not_admin(&self, caller: &Caller) -> Status {
        Status::permission_denied(format!(
            "permission denied: {} is not root and not in the {} group",
            caller.user, self.admin_group
        ))
    }

    /// The caller of `request` if it may make a call that needs `access`; `permission denied`
    /// otherwise, and `unauthenticated` when the transport attached no identity.
    pub fn check<'r, T>(
        &self,
        request: &'r Request<T>,
        access: Access,
    ) -> Result<&'r Caller, Status> {
        let caller = caller(request)?;
        if self.allows(caller, access) {
            Ok(caller)
        } else {
            Err(self.not_admin(caller))
        }
    }
}

/// The identity the transport attached to `request`.
pub fn caller<T>(request: &Request<T>) -> Result<&Caller, Status> {
    request
        .extensions()
        .get::<Caller>()
        .ok_or_else(|| Status::unauthenticated("the connection carries no caller identity"))
}
