//! Elevation for control calls (ui-spec 2.4): what scribed asks the OS when a caller outside root
//! and the admin group makes a control call. Linux: polkit `CheckAuthorization` about the calling
//! process, with user interaction allowed (the caller's polkit agent asks for the password).
//! macOS: the Authorization Services right, from the external form the client sent, without
//! interaction. Windows: nothing; an elevated `scribe.exe` is an Administrator already.

use std::sync::Arc;

use scribe_api::access::Authoriser;

/// The authoriser for this OS, if it has one.
pub fn os() -> Option<Arc<dyn Authoriser>> {
    #[cfg(target_os = "linux")]
    {
        Some(Arc::new(polkit::Polkit))
    }
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(macos::Authorization))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
pub mod polkit {
    //! polkit over D-Bus (`zbus`): `CheckAuthorization` for [`ACTION_ID`] about the caller's
    //! process, named by pid, start time and uid from the connection (a pid reused by another
    //! process, or a process that changed its uid since, doesn't match), so the answer is about the
    //! process that connected and nothing the client says. The action's `org.freedesktop.policykit.owner`
    //! annotation lets scribed ask after it left root (`[daemon] user = "scribe"`).

    use std::collections::HashMap;
    use std::time::Duration;

    use scribe_api::access::{AuthFuture, Authoriser, Caller, Refusal, Verdict};
    use scribe_api::elevation::{Elevation, ACTION_ID};
    use tracing::{debug, warn};
    use zbus::Variant;

    const DESTINATION: &str = "org.freedesktop.PolicyKit1";
    const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
    const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
    /// `AllowUserInteraction`.
    const ALLOW_INTERACTION: u32 = 1;

    /// How long a password prompt may stay open: inside the API's call limit (30 s), so the
    /// client gets the answer rather than a timeout. The prompt is cancelled after it.
    pub const PROMPT_WAIT: Duration = Duration::from_secs(25);

    /// What polkit answered, before it becomes a [`Verdict`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Answer {
        pub authorized: bool,
        /// Authorization could be had with a password, but nobody was asked (no agent).
        pub challenge: bool,
        pub details: HashMap<String, String>,
    }

    /// The verdict for polkit's answer: a challenge left unanswered means no agent was there
    /// (as `pkexec` reads it), `polkit.dismissed` that the user closed the prompt.
    pub fn verdict(answer: &Answer) -> Verdict {
        if answer.authorized {
            Verdict::Allowed(Elevation::Polkit)
        } else if answer
            .details
            .get("polkit.dismissed")
            .is_some_and(|v| !v.is_empty())
        {
            Verdict::Refused(Refusal::Dismissed, "the polkit prompt was dismissed".into())
        } else if answer.challenge {
            Verdict::Refused(
                Refusal::NoAgent,
                "polkit found no authentication agent to ask for a password".into(),
            )
        } else {
            Verdict::Refused(Refusal::Denied, "polkit said no".into())
        }
    }

    /// The `unix-process` subject for `caller`; `None` when the connection gave no pid or start
    /// time (then polkit isn't asked).
    pub fn subject(
        caller: &Caller,
    ) -> Option<(&'static str, HashMap<&'static str, Variant<'static>>)> {
        let pid = u32::try_from(caller.pid?).ok()?;
        let mut details = HashMap::new();
        details.insert("pid", Variant::from(pid));
        details.insert("start-time", Variant::from(caller.start_time?));
        if let Some(uid) = caller.uid.and_then(|u| i32::try_from(u).ok()) {
            details.insert("uid", Variant::from(uid));
        }
        Some(("unix-process", details))
    }

    /// Asks the system bus's polkit, on a connection of its own per question (control calls are
    /// rare, and a bus or polkit restart in between costs nothing).
    #[derive(Debug, Default)]
    pub struct Polkit;

    impl Polkit {
        async fn ask(&self, caller: &Caller) -> Verdict {
            let Some(subject) = subject(caller) else {
                return Verdict::Refused(
                    Refusal::Unavailable,
                    "the connection gave no process to ask polkit about".into(),
                );
            };
            let bus = match zbus::Connection::system().await {
                Ok(b) => b,
                Err(e) => {
                    warn!("polkit: cannot reach the system bus: {e}");
                    return Verdict::Refused(
                        Refusal::Unavailable,
                        format!("polkit can't be asked (system bus: {e})"),
                    );
                }
            };
            let cancel = format!("scribed-{}-{}", std::process::id(), next_id());
            let details: HashMap<&str, &str> = HashMap::new();
            let body = (
                subject,
                ACTION_ID,
                details,
                ALLOW_INTERACTION,
                cancel.as_str(),
            );
            let call = bus.call_method(
                Some(DESTINATION),
                PATH,
                Some(INTERFACE),
                "CheckAuthorization",
                &body,
            );
            let reply = match tokio::time::timeout(PROMPT_WAIT, call).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(e)) => {
                    warn!("polkit: CheckAuthorization failed: {e}");
                    return Verdict::Refused(Refusal::Unavailable, format!("polkit failed: {e}"));
                }
                Err(_) => {
                    let _ = bus
                        .call_method(
                            Some(DESTINATION),
                            PATH,
                            Some(INTERFACE),
                            "CancelCheckAuthorization",
                            &(cancel.as_str(),),
                        )
                        .await;
                    return Verdict::Refused(
                        Refusal::Timeout,
                        format!(
                            "nobody answered the polkit prompt within {} s",
                            PROMPT_WAIT.as_secs()
                        ),
                    );
                }
            };
            match reply
                .body()
                .deserialize::<(bool, bool, HashMap<String, String>)>()
            {
                Ok((authorized, challenge, details)) => {
                    let answer = Answer {
                        authorized,
                        challenge,
                        details,
                    };
                    debug!(?answer, "polkit answered");
                    verdict(&answer)
                }
                Err(e) => Verdict::Refused(
                    Refusal::Unavailable,
                    format!("polkit's answer can't be read: {e}"),
                ),
            }
        }
    }

    fn next_id() -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    impl Authoriser for Polkit {
        fn authorise<'a>(&'a self, caller: &'a Caller, _proof: Option<&'a [u8]>) -> AuthFuture<'a> {
            Box::pin(self.ask(caller))
        }
    }
}

#[cfg(target_os = "macos")]
pub mod macos {
    //! Authorization Services: the external form from the request's metadata, checked without
    //! interaction ([`scribe_api::authorization::check`]).

    use scribe_api::access::{AuthFuture, Authoriser, Caller, Refusal, Verdict};
    use scribe_api::authorization::{self, AuthError};
    use scribe_api::elevation::Elevation;

    pub struct Authorization;

    /// The verdict for the check's result.
    pub fn verdict(result: Result<(), AuthError>) -> Verdict {
        match result {
            Ok(()) => Verdict::Allowed(Elevation::Authorization),
            Err(AuthError::BadForm) => Verdict::Refused(
                Refusal::NoProof,
                "the authorization sent is not a valid one".into(),
            ),
            Err(e @ (AuthError::Denied | AuthError::Canceled | AuthError::NoInteraction)) => {
                Verdict::Refused(
                    Refusal::Denied,
                    format!("the authorization sent doesn't hold the right ({e})"),
                )
            }
            Err(e) => Verdict::Refused(Refusal::Unavailable, e.to_string()),
        }
    }

    impl Authoriser for Authorization {
        fn authorise<'a>(&'a self, _caller: &'a Caller, proof: Option<&'a [u8]>) -> AuthFuture<'a> {
            let proof = proof.map(<[u8]>::to_vec);
            Box::pin(async move {
                let Some(form) = proof else {
                    return Verdict::Refused(
                        Refusal::NoProof,
                        "the call carried no authorization (use sudo, join the group, or `scribe tui` in a GUI session)"
                            .into(),
                    );
                };
                match tokio::task::spawn_blocking(move || authorization::check(&form)).await {
                    Ok(result) => verdict(result),
                    Err(e) => Verdict::Refused(Refusal::Unavailable, e.to_string()),
                }
            })
        }
    }
}
