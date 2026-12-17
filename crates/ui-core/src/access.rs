//! Whether this user may make control calls (ui-spec 2.4), so an action is refused up front with
//! the reason instead of failing at scribed. scribed decides in the end: a refusal from it is
//! remembered, so the next control action is refused up front too. Elevation (polkit,
//! Authorization Services, UAC) is ui-spec step 3; until then a user outside the admin group is
//! told how to get the right.

use serde::Serialize;

/// What this user may do with control calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "control", content = "reason", rename_all = "snake_case")]
pub enum Access {
    /// root / Administrator, or a member of the admin group.
    Allowed,
    /// Not allowed, and why (shown in the status bar).
    Refused(String),
    /// Not known here (Windows until step 3); scribed's answer decides.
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
}

/// The message for a user outside `admin_group`.
pub fn not_admin(user: &str, admin_group: &str) -> String {
    let fix = if cfg!(windows) {
        "start scribe from an elevated terminal".to_owned()
    } else {
        format!("use sudo or join the {admin_group} group")
    };
    format!("{user} is not root and not in the {admin_group} group: {fix}")
}

/// This process's access to control calls, with `admin_group` as `[api] admin_group` names it.
pub fn detect(admin_group: &str) -> Access {
    #[cfg(unix)]
    {
        unix::detect(admin_group)
    }
    #[cfg(not(unix))]
    {
        let _ = admin_group;
        Access::Unknown
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::{CStr, CString};

    use super::{not_admin, Access};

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
            return Access::Refused(format!(
                "there is no {admin_group} group on this computer: use sudo"
            ));
        };
        if groups_of(&user, gid).contains(&admin) {
            Access::Allowed
        } else {
            Access::Refused(not_admin(&user, admin_group))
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
