//! What scribed makes of the OS's answers about a control call (ui-spec 2.4); the real polkit is
//! asked in the privileged integration test, the real Authorization Services by hand
//! (`workfiles/status.md`).

#[test]
fn every_system_has_its_authoriser() {
    let os = scribe_daemon::elevation::os();
    assert_eq!(
        os.is_some(),
        cfg!(any(target_os = "linux", target_os = "macos")),
        "Windows elevates through UAC, outside scribed"
    );
}

#[cfg(target_os = "linux")]
mod polkit {
    use std::collections::HashMap;

    use scribe_api::access::{Caller, Elevation, Refusal, Verdict};
    use scribe_daemon::elevation::polkit::{subject, verdict, Answer};
    use zbus::Variant;

    fn answer(authorized: bool, challenge: bool, details: &[(&str, &str)]) -> Answer {
        Answer {
            authorized,
            challenge,
            details: details
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<HashMap<_, _>>(),
        }
    }

    #[test]
    fn polkit_answers_become_verdicts() {
        assert_eq!(
            verdict(&answer(true, false, &[])),
            Verdict::Allowed(Elevation::Polkit)
        );
        let kind = |a: &Answer| match verdict(a) {
            Verdict::Refused(kind, _) => Some(kind),
            Verdict::Allowed(_) => None,
        };
        // As pkexec reads it: a challenge nobody answered means no agent.
        assert_eq!(kind(&answer(false, true, &[])), Some(Refusal::NoAgent));
        assert_eq!(
            kind(&answer(false, false, &[("polkit.dismissed", "true")])),
            Some(Refusal::Dismissed)
        );
        assert_eq!(kind(&answer(false, false, &[])), Some(Refusal::Denied));
    }

    #[test]
    fn the_subject_is_the_process_that_connected() {
        let caller = Caller {
            user: "bob".into(),
            uid: Some(1000),
            pid: Some(4242),
            start_time: Some(987_654),
            ..Caller::default()
        };
        let (kind, details) = subject(&caller).unwrap();
        assert_eq!(kind, "unix-process");
        assert_eq!(details["pid"], Variant::from(4242u32));
        assert_eq!(details["start-time"], Variant::from(987_654u64));
        assert_eq!(details["uid"], Variant::from(1000i32));
        // Without a pid or start time there is nothing to ask about.
        assert!(subject(&Caller {
            start_time: None,
            ..caller.clone()
        })
        .is_none());
        assert!(subject(&Caller {
            pid: None,
            ..caller
        })
        .is_none());
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use scribe_api::access::{Elevation, Refusal, Verdict};
    use scribe_api::authorization::{check, AuthError};
    use scribe_daemon::elevation::macos::verdict;

    #[test]
    fn authorization_results_become_verdicts() {
        assert_eq!(verdict(Ok(())), Verdict::Allowed(Elevation::Authorization));
        let kind = |r| match verdict(r) {
            Verdict::Refused(kind, _) => Some(kind),
            Verdict::Allowed(_) => None,
        };
        assert_eq!(kind(Err(AuthError::BadForm)), Some(Refusal::NoProof));
        assert_eq!(kind(Err(AuthError::Denied)), Some(Refusal::Denied));
        assert_eq!(kind(Err(AuthError::Canceled)), Some(Refusal::Denied));
        assert_eq!(kind(Err(AuthError::Other(-1))), Some(Refusal::Unavailable));
    }

    #[test]
    fn an_external_form_of_the_wrong_length_is_refused_before_asking() {
        assert_eq!(check(&[0u8; 31]), Err(AuthError::BadForm));
        assert_eq!(check(&[0u8; 33]), Err(AuthError::BadForm));
    }

    // securityd takes about 5 s to refuse it and slows the trust-store tests running beside it,
    // so it stays out of the fast run (manual macOS checklist, workfiles/status.md).
    #[test]
    #[ignore = "asks securityd (about 5 s); run with --run-ignored only"]
    fn a_made_up_external_form_is_refused_without_a_prompt() {
        // 32 bytes that no authorization was externalized as.
        assert!(check(&[0x5au8; 32]).is_err());
    }
}
