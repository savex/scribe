//! macOS Authorization Services for control calls (ui-spec 2.4): the client obtains the right
//! [`ACTION_ID`](crate::elevation::ACTION_ID) (rule `authenticate-admin`, 5 minutes, added to the
//! authorization database by the `.pkg`), prompting for an administrator's password, and sends the
//! authorization's 32-byte external form with the call; scribed rebuilds the authorization from it
//! and copies the right without interaction, so it holds only if the client really obtained it.
//! The same check Apple's privileged-helper samples make.
//!
//! The external form is a bearer token for the authorization while it lasts: it only travels on
//! the socket, which the client checked belongs to root before sending (specs 12.1.1).
//!
//! The functions block (the prompt waits for the user): call them off the async runtime.

use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::ptr::{null, null_mut};

use crate::elevation::ACTION_ID;

/// Bytes in an external form.
pub const EXTERNAL_FORM: usize = 32;

#[repr(C)]
struct AuthorizationOpaqueRef {
    _private: [u8; 0],
}
type AuthorizationRef = *const AuthorizationOpaqueRef;
type OSStatus = i32;

#[repr(C)]
struct AuthorizationItem {
    name: *const c_char,
    value_length: usize,
    value: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct AuthorizationItemSet {
    count: u32,
    items: *mut AuthorizationItem,
}

#[repr(C)]
struct AuthorizationExternalForm {
    bytes: [c_char; EXTERNAL_FORM],
}

const FLAG_INTERACTION_ALLOWED: u32 = 1 << 0;
const FLAG_EXTEND_RIGHTS: u32 = 1 << 1;
const FLAG_PRE_AUTHORIZE: u32 = 1 << 4;

const ERR_DENIED: OSStatus = -60005;
const ERR_CANCELED: OSStatus = -60006;
const ERR_INTERACTION_NOT_ALLOWED: OSStatus = -60007;

const CALLER_SECURITY_SESSION: u32 = u32::MAX;
const SESSION_HAS_GRAPHIC_ACCESS: u32 = 0x0010;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn AuthorizationCreate(
        rights: *const AuthorizationItemSet,
        environment: *const AuthorizationItemSet,
        flags: u32,
        authorization: *mut AuthorizationRef,
    ) -> OSStatus;
    fn AuthorizationFree(authorization: AuthorizationRef, flags: u32) -> OSStatus;
    fn AuthorizationCopyRights(
        authorization: AuthorizationRef,
        rights: *const AuthorizationItemSet,
        environment: *const AuthorizationItemSet,
        flags: u32,
        authorized: *mut *mut AuthorizationItemSet,
    ) -> OSStatus;
    fn AuthorizationMakeExternalForm(
        authorization: AuthorizationRef,
        form: *mut AuthorizationExternalForm,
    ) -> OSStatus;
    fn AuthorizationCreateFromExternalForm(
        form: *const AuthorizationExternalForm,
        authorization: *mut AuthorizationRef,
    ) -> OSStatus;
    fn SessionGetInfo(session: u32, session_id: *mut u32, attributes: *mut u32) -> OSStatus;
}

/// Why the right wasn't obtained or didn't check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Wrong password, or a rule that says no.
    Denied,
    /// The user closed the prompt.
    Canceled,
    /// No prompt can be shown (no GUI session: SSH).
    NoInteraction,
    /// The external form isn't one (wrong size, unknown or expired authorization).
    BadForm,
    /// Any other status.
    Other(i32),
}

impl AuthError {
    fn from_status(status: OSStatus) -> Self {
        match status {
            ERR_DENIED => AuthError::Denied,
            ERR_CANCELED => AuthError::Canceled,
            ERR_INTERACTION_NOT_ALLOWED => AuthError::NoInteraction,
            s => AuthError::Other(s),
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Denied => f.write_str("the administrator password was not accepted"),
            AuthError::Canceled => f.write_str("the password prompt was dismissed"),
            AuthError::NoInteraction => {
                f.write_str("no password prompt can be shown here (no GUI session)")
            }
            AuthError::BadForm => f.write_str("the authorization sent is not a valid one"),
            AuthError::Other(s) => write!(f, "Authorization Services failed (status {s})"),
        }
    }
}

/// An authorization, freed when dropped.
struct Auth(AuthorizationRef);

// SAFETY: an AuthorizationRef is an opaque handle to state kept by the security server; the API
// may be called from any thread, and `Client` serializes use through `&mut`.
unsafe impl Send for Auth {}

impl Drop for Auth {
    fn drop(&mut self) {
        // SAFETY: created by AuthorizationCreate / AuthorizationCreateFromExternalForm, freed once.
        unsafe { AuthorizationFree(self.0, 0) };
    }
}

/// Copies the control right into `auth` with `flags`.
fn copy_right(auth: &Auth, flags: u32) -> Result<(), AuthError> {
    let name = CString::new(ACTION_ID).expect("no NUL in the right's name");
    let mut item = AuthorizationItem {
        name: name.as_ptr(),
        value_length: 0,
        value: null_mut(),
        flags: 0,
    };
    let rights = AuthorizationItemSet {
        count: 1,
        items: &mut item,
    };
    // SAFETY: `rights` and the name outlive the call; the authorized set isn't asked for.
    let status = unsafe { AuthorizationCopyRights(auth.0, &rights, null(), flags, null_mut()) };
    if status == 0 {
        Ok(())
    } else {
        Err(AuthError::from_status(status))
    }
}

/// The client side: one authorization for the life of the program, so the right obtained once
/// holds for the rule's 5 minutes without another prompt.
#[derive(Default)]
pub struct Client {
    auth: Option<Auth>,
}

impl Client {
    pub fn new() -> Self {
        Self::default()
    }

    /// Obtains the right (prompting for an administrator's password when it isn't held) and
    /// returns the authorization's external form for [`PROOF_KEY`](crate::elevation::PROOF_KEY).
    pub fn proof(&mut self) -> Result<Vec<u8>, AuthError> {
        if self.auth.is_none() {
            let mut auth: AuthorizationRef = null();
            // SAFETY: an empty authorization; `auth` is written on success.
            let status = unsafe { AuthorizationCreate(null(), null(), 0, &mut auth) };
            if status != 0 {
                return Err(AuthError::from_status(status));
            }
            self.auth = Some(Auth(auth));
        }
        let auth = self.auth.as_ref().expect("created above");
        copy_right(
            auth,
            FLAG_INTERACTION_ALLOWED | FLAG_EXTEND_RIGHTS | FLAG_PRE_AUTHORIZE,
        )?;
        let mut form = AuthorizationExternalForm {
            bytes: [0; EXTERNAL_FORM],
        };
        // SAFETY: `form` is written by the call.
        let status = unsafe { AuthorizationMakeExternalForm(auth.0, &mut form) };
        if status != 0 {
            return Err(AuthError::from_status(status));
        }
        Ok(form.bytes.iter().map(|b| *b as u8).collect())
    }
}

/// The daemon side: whether the authorization behind `form` holds the control right, without
/// interaction (scribed never shows a prompt).
pub fn check(form: &[u8]) -> Result<(), AuthError> {
    if form.len() != EXTERNAL_FORM {
        return Err(AuthError::BadForm);
    }
    let mut external = AuthorizationExternalForm {
        bytes: [0; EXTERNAL_FORM],
    };
    for (to, from) in external.bytes.iter_mut().zip(form) {
        *to = *from as c_char;
    }
    let mut auth: AuthorizationRef = null();
    // SAFETY: `external` holds 32 bytes; `auth` is written on success.
    let status = unsafe { AuthorizationCreateFromExternalForm(&external, &mut auth) };
    if status != 0 {
        return Err(AuthError::BadForm);
    }
    copy_right(&Auth(auth), FLAG_EXTEND_RIGHTS)
}

/// Whether this process's security session can show a password prompt (a console login, not
/// SSH).
pub fn has_gui_session() -> bool {
    let (mut id, mut attributes) = (0u32, 0u32);
    // SAFETY: both out-pointers are valid.
    let status = unsafe { SessionGetInfo(CALLER_SECURITY_SESSION, &mut id, &mut attributes) };
    status == 0 && attributes & SESSION_HAS_GRAPHIC_ACCESS != 0
}
