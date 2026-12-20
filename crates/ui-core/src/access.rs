//! Whether this user may make control calls (ui-spec 2.4), so an action is refused up front with
//! the reason instead of failing at scribed. scribed decides in the end: a refusal from it is
//! remembered, so the next control action is refused up front too, unless asking again may help
//! (a dismissed prompt, no polkit agent yet).
//!
//! A user outside root and the admin group may still make control calls after the OS says yes
//! ([`Access::Elevate`]): on Linux scribed asks polkit (the user's agent shows the prompt; in a
//! terminal without one, `pkttyagent`); on macOS this program obtains the Authorization Services
//! right (a password prompt, so only in a GUI session) and sends it with the call. On Windows a
//! control call needs an elevated terminal (UAC) or the admin group.

pub use scribe_api::elevation::Elevation;
use serde::Serialize;

/// The polkit policy the packages install (Linux): without it polkit doesn't know the action.
pub const POLKIT_POLICY: &str = "/usr/share/polkit-1/actions/io.github.savex.scribe.policy";

/// What this user may do with control calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "control", content = "reason", rename_all = "snake_case")]
pub enum Access {
    /// root / Administrator, or a member of the admin group.
    Allowed,
    /// Allowed once the OS says yes (a password prompt), asked through `by`.
    Elevate(Elevation),
    /// Not allowed, and why (shown in the status bar).
    Refused(String),
    /// Not known here; scribed's answer decides.
    Unknown,
}

impl Access {
    /// The reason a control call would be refused, if it would.
    pub fn refusal(&self) -> Option<&str> {
        match self {
            Access::Refused(why) => Some(why),
            _ => None,
        }
    }

    /// How a control call is elevated, if it needs to be.
    pub fn elevation(&self) -> Option<Elevation> {
        match self {
            Access::Elevate(by) => Some(*by),
            _ => None,
        }
    }
}

/// The message for a user outside `admin_group` who can't be elevated here.
pub fn not_admin(user: &str, admin_group: &str) -> String {
    let fix = if cfg!(windows) {
        format!("start scribe from an elevated terminal (Run as administrator) or join the {admin_group} group")
    } else {
        format!("use sudo or join the {admin_group} group")
    };
    format!("{user} is not root and not in the {admin_group} group: {fix}")
}

/// The status-bar line while a control call waits for the OS.
pub fn asking(by: Elevation) -> &'static str {
    match by {
        Elevation::Polkit => "asking polkit (the password prompt is your polkit agent's)…",
        Elevation::Authorization => "asking for an administrator's password…",
        Elevation::Uac => "waiting for UAC…",
    }
}

/// What to do when polkit found no agent to ask: `pid` is this program's.
pub fn no_agent_hint(pid: u32) -> String {
    format!(
        "no polkit agent to ask for a password: run `pkttyagent --process {pid}` in another terminal and try again (or use sudo, or join the admin group)"
    )
}

/// This process's access to control calls, with `admin_group` as `[api] admin_group` names it.
pub fn detect(admin_group: &str) -> Access {
    #[cfg(unix)]
    {
        unix::detect(admin_group)
    }
    #[cfg(windows)]
    {
        windows::detect(admin_group)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = admin_group;
        Access::Unknown
    }
}

/// For a user outside the admin group: how this system elevates, given whether polkit's policy
/// is installed (Linux) and whether a password prompt can be shown (macOS GUI session).
pub fn elevation_here(user: &str, admin_group: &str, polkit_policy: bool, gui: bool) -> Access {
    if cfg!(target_os = "linux") && polkit_policy {
        Access::Elevate(Elevation::Polkit)
    } else if cfg!(target_os = "macos") && gui {
        Access::Elevate(Elevation::Authorization)
    } else if cfg!(target_os = "macos") {
        Access::Refused(format!(
            "{user} is not root and not in the {admin_group} group, and there is no GUI session for the password prompt (SSH?): use sudo or join the {admin_group} group"
        ))
    } else {
        Access::Refused(not_admin(user, admin_group))
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::{CStr, CString};

    use super::{elevation_here, Access, POLKIT_POLICY};

    const BUFFER: usize = 16 * 1024;

    // `getgrouplist` takes `c_int` group ids on macOS and `gid_t` elsewhere.
    #[cfg(target_os = "macos")]
    type GroupId = libc::c_int;
    #[cfg(not(target_os = "macos"))]
    type GroupId = libc::gid_t;

    pub fn detect(admin_group: &str) -> Access {
        // SAFETY: getuid / getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        if uid == 0 {
            return Access::Allowed;
        }
        let Some(user) = user_name(uid) else {
            return Access::Unknown;
        };
        let Some(admin) = group_id(admin_group) else {
            // No admin group: the OS may still elevate.
            return match elevation_here(
                &user,
                admin_group,
                std::path::Path::new(POLKIT_POLICY).exists(),
                gui_session(),
            ) {
                Access::Refused(_) => Access::Refused(format!(
                    "there is no {admin_group} group on this computer: use sudo"
                )),
                other => other,
            };
        };
        if groups_of(&user, gid).contains(&admin) {
            return Access::Allowed;
        }
        let polkit = std::path::Path::new(POLKIT_POLICY).exists();
        elevation_here(&user, admin_group, polkit, gui_session())
    }

    fn gui_session() -> bool {
        #[cfg(target_os = "macos")]
        {
            scribe_api::authorization::has_gui_session()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    fn user_name(uid: u32) -> Option<String> {
        let mut buf = vec![0 as libc::c_char; BUFFER];
        // SAFETY: passwd is plain data; getpwuid_r writes it and its strings into `buf`.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        // SAFETY: the pointers are valid for the lengths given; `result` says whether pwd was set.
        let rc =
            unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        // SAFETY: pw_name points into `buf` and ends with NUL.
        Some(
            unsafe { CStr::from_ptr(pwd.pw_name) }
                .to_string_lossy()
                .into_owned(),
        )
    }

    fn group_id(name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        let mut buf = vec![0 as libc::c_char; BUFFER];
        // SAFETY: group is plain data; getgrnam_r writes it and its strings into `buf`.
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        // SAFETY: as in user_name.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        (rc == 0 && !result.is_null()).then_some(grp.gr_gid)
    }

    /// The groups the user database gives `user` (as scribed looks them up), `gid` included.
    #[allow(clippy::unnecessary_cast)]
    fn groups_of(user: &str, gid: u32) -> Vec<u32> {
        let Ok(name) = CString::new(user) else {
            return vec![gid];
        };
        let mut count: libc::c_int = 64;
        loop {
            let mut ids = vec![0 as GroupId; count as usize];
            let before = count;
            // SAFETY: `ids` holds `count` entries; getgrouplist writes at most that many and sets
            // `count` to the number found (or needed when it returns -1).
            let rc = unsafe {
                libc::getgrouplist(name.as_ptr(), gid as GroupId, ids.as_mut_ptr(), &mut count)
            };
            if rc >= 0 {
                ids.truncate(count.max(0) as usize);
                return ids.into_iter().map(|g| g as u32).collect();
            }
            count = if count > before { count } else { before * 2 };
            if count > 65_536 {
                return vec![gid];
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    //! The token of this process, as scribed's pipe reads it: SYSTEM or an enabled (elevated)
    //! Administrators group may make control calls, and so may members of the admin group.

    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{CheckTokenMembership, LookupAccountNameW};

    use super::{not_admin, Access};

    const SID_SYSTEM: &str = "S-1-5-18";
    const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Whether this thread's token holds the SID, enabled.
    fn member(sid: *mut c_void) -> bool {
        let mut is = 0;
        // SAFETY: a null token means this thread's (an impersonation copy of the process token).
        unsafe { CheckTokenMembership(null_mut(), sid, &mut is) != 0 && is != 0 }
    }

    fn member_of_sid(text: &str) -> bool {
        let mut sid = null_mut();
        // SAFETY: `sid` is allocated by the call and freed below.
        if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
            return false;
        }
        let yes = member(sid);
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(sid) };
        yes
    }

    fn member_of_group(name: &str) -> bool {
        let name = wide(name);
        let mut sid = vec![0u64; 16];
        let mut sid_len = (sid.len() * 8) as u32;
        let mut domain = vec![0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut kind = 0;
        // SAFETY: the buffers are as large as the lengths given.
        let found = unsafe {
            LookupAccountNameW(
                null(),
                name.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        } != 0;
        found && member(sid.as_mut_ptr().cast())
    }

    pub fn detect(admin_group: &str) -> Access {
        if member_of_sid(SID_SYSTEM)
            || member_of_sid(SID_ADMINISTRATORS)
            || member_of_group(admin_group)
        {
            return Access::Allowed;
        }
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "this user".into());
        Access::Refused(not_admin(&user, admin_group))
    }
}
