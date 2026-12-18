//! INT-23: elevation for control calls (ui-spec 2.4, 7) on a running scribed over the real socket,
//! with a fake authoriser in place of polkit / Authorization Services: what the OS says decides,
//! the macOS proof travels in the request's metadata, a refusal carries its kind to the client,
//! admin-group members are never asked, and the audit record says how a call was elevated.
//! The real polkit is asked in [`polkit`] (privileged, Sensor tests on Linux).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use scribe_api::access::{AuthFuture, Authoriser, Caller, Elevation, Refusal, Verdict};
use scribe_api::elevation::{refusal_of, PROOF_KEY};
use scribe_api::pb;
use scribe_test_support::FakeSensor;

use crate::api::{audits, has, is_root, my_admin_group, Daemon};

/// The proof [`Fake`] accepts as an Authorization Services external form.
pub(crate) const GOOD_PROOF: &[u8] = b"an external form of 32 bytes....";

/// What the fake OS was asked: the caller's pid and the proof sent.
pub(crate) type Asked = Arc<Mutex<Vec<(Option<i32>, Option<Vec<u8>>)>>>;

/// Answers from a queue (the last one repeats); a call carrying [`GOOD_PROOF`] is allowed as
/// `authorization` whatever the queue says.
pub(crate) struct Fake {
    answers: Mutex<VecDeque<Verdict>>,
    pub(crate) asked: Asked,
}

impl Fake {
    pub(crate) fn new(answers: Vec<Verdict>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            asked: Arc::default(),
        })
    }
}

impl Authoriser for Fake {
    fn authorise<'a>(&'a self, caller: &'a Caller, proof: Option<&'a [u8]>) -> AuthFuture<'a> {
        self.asked
            .lock()
            .unwrap()
            .push((caller.pid, proof.map(<[u8]>::to_vec)));
        let verdict = if proof == Some(GOOD_PROOF) {
            Verdict::Allowed(Elevation::Authorization)
        } else {
            let mut answers = self.answers.lock().unwrap();
            if answers.len() > 1 {
                answers.pop_front().unwrap()
            } else {
                answers.front().cloned().unwrap()
            }
        };
        Box::pin(async move { verdict })
    }
}

const NO_GROUP: &str = "[api]\nadmin_group = 'scribe-test-no-such-group'";

async fn daemon(extra: &str, fake: &Arc<Fake>) -> Daemon {
    Daemon::start_authorised(
        scribe_test_support::tempdir().unwrap(),
        "caution",
        extra,
        Box::new(FakeSensor::from_observations(vec![])),
        Some(fake.clone() as Arc<dyn Authoriser>),
    )
    .await
}

fn set_mode(mode: &str) -> pb::SetModeRequest {
    pb::SetModeRequest { mode: mode.into() }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_call_the_os_allows_is_audited_with_how() {
    let fake = Fake::new(vec![Verdict::Allowed(Elevation::Polkit)]);
    let daemon = daemon(NO_GROUP, &fake).await;
    let mut client = daemon.client().await;
    let reply = client
        .set_mode(set_mode("alert"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (reply.previous.as_str(), reply.mode.as_str()),
        ("caution", "alert")
    );
    let asked = fake.asked.lock().unwrap().clone();
    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    if is_root() {
        assert!(asked.is_empty(), "root is never asked: {asked:?}");
        assert!(!has(&audits, "elevated="), "{audits:#?}");
        return;
    }
    // The process that connected, as the transport saw it.
    assert_eq!(asked, [(Some(std::process::id() as i32), None)]);
    assert!(has(&audits, "elevated=polkit)"), "{audits:#?}");
    assert!(has(&audits, "mode set to alert"), "{audits:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_reaches_the_client_with_its_kind_and_is_audited() {
    if is_root() {
        return;
    }
    let fake = Fake::new(vec![Verdict::Refused(
        Refusal::Dismissed,
        "the polkit prompt was dismissed".into(),
    )]);
    let daemon = daemon(NO_GROUP, &fake).await;
    let mut client = daemon.client().await;
    let err = client
        .hibernate(pb::HibernateRequest { for_s: Some(60) })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
    assert_eq!(refusal_of(&err), Some(Refusal::Dismissed), "{err:?}");
    assert!(
        err.message().ends_with(
            "is not root and not in the scribe-test-no-such-group group, and the polkit prompt was dismissed"
        ),
        "{err}"
    );
    let status = client
        .get_status(pb::StatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.run_state, "running");
    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    assert!(has(&audits, "refused Hibernate from "), "{audits:#?}");
    assert!(has(&audits, "prompt was dismissed"), "{audits:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_macos_proof_travels_in_the_metadata() {
    if is_root() {
        return;
    }
    let fake = Fake::new(vec![Verdict::Refused(
        Refusal::NoProof,
        "the call carried no authorization".into(),
    )]);
    let daemon = daemon(NO_GROUP, &fake).await;
    let mut client = daemon.client().await;
    let bare = client.set_mode(set_mode("alert")).await.unwrap_err();
    assert_eq!(refusal_of(&bare), Some(Refusal::NoProof), "{bare:?}");

    let mut request = tonic::Request::new(set_mode("alert"));
    request.metadata_mut().insert_bin(
        PROOF_KEY,
        tonic::metadata::MetadataValue::from_bytes(GOOD_PROOF),
    );
    client.set_mode(request).await.unwrap();

    // A proof over the size limit is refused before the OS is asked.
    let mut request = tonic::Request::new(set_mode("learn"));
    request.metadata_mut().insert_bin(
        PROOF_KEY,
        tonic::metadata::MetadataValue::from_bytes(&[7u8; 1024]),
    );
    let large = client.set_mode(request).await.unwrap_err();
    assert_eq!(refusal_of(&large), Some(Refusal::NoProof), "{large:?}");

    let asked = fake.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[1].1.as_deref(), Some(GOOD_PROOF));
    let dir = daemon.stop().await;
    let audits = audits(dir.path()).await;
    assert!(has(&audits, "elevated=authorization)"), "{audits:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_group_members_are_never_asked() {
    let fake = Fake::new(vec![Verdict::Refused(Refusal::Denied, "no".into())]);
    let daemon = daemon(&my_admin_group(), &fake).await;
    let mut client = daemon.client().await;
    client.set_mode(set_mode("alert")).await.unwrap();
    client
        .edit_baseline(pb::EditBaselineRequest {
            add: vec!["api.example.com".into()],
            remove: vec![],
        })
        .await
        .unwrap();
    assert!(fake.asked.lock().unwrap().is_empty());
    let dir = daemon.stop().await;
    assert!(!has(&audits(dir.path()).await, "elevated="));
}

/// polkit itself (Sensor tests, Linux): root, `polkitd` on the system bus, the policy file from
/// `packaging/linux/` installed and a plain user `scribe-polkit-test`, made by the workflow. A
/// child process run as that user makes the control call (the test opens the socket to it); polkit
/// says yes with a rule for it, and no without one (no agent to ask).
#[cfg(target_os = "linux")]
mod polkit {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use super::*;

    /// The test user the Sensor tests workflow creates.
    const USER: &str = "scribe-polkit-test";
    const RULE: &str = "/etc/polkit-1/rules.d/49-scribe-polkit-test.rules";

    fn id_of(user: &str, which: &str) -> u32 {
        let out = Command::new("id").args([which, user]).output().unwrap();
        assert!(
            out.status.success(),
            "no user {user}: the workflow makes it"
        );
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    }

    /// `scribe mode <mode>` as [`USER`], with a copy of the CLI in the daemon's folder (the build
    /// folder may be closed to other users).
    fn mode_as_user(daemon: &Daemon, mode: &str) -> std::process::Output {
        let scribe = daemon.dir.path().join("scribe");
        if !scribe.exists() {
            std::fs::copy(env!("CARGO_BIN_EXE_scribe-under-test"), &scribe).unwrap();
            std::fs::set_permissions(&scribe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Command::new(scribe)
            .args([
                "--socket",
                &daemon.socket.display().to_string(),
                "mode",
                mode,
            ])
            .gid(id_of(USER, "-g"))
            .uid(id_of(USER, "-u"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
    }

    /// Lets [`USER`] into the daemon's folder and socket (the test runs as root).
    fn open_up(daemon: &Daemon) {
        for p in [daemon.dir.path(), &daemon.dir.path().join("run")] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&daemon.socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    }

    fn write_rule(allow: bool) {
        if allow {
            std::fs::write(
                RULE,
                format!(
                    "polkit.addRule(function(action, subject) {{\n  if (action.id == \"io.github.savex.scribe.control\" && subject.user == \"{USER}\") {{\n    return polkit.Result.YES;\n  }}\n}});\n"
                ),
            )
            .unwrap();
        } else {
            let _ = std::fs::remove_file(RULE);
        }
        // polkitd reads rules on change; give it a moment.
        std::thread::sleep(std::time::Duration::from_secs(2));
    }

    /// `sudo <integration test binary> --ignored --exact elevation::polkit::polkit_decides_a_control_call_from_a_scribe_member`
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "root, polkitd, the policy file and the test user: Sensor tests (Linux)"]
    async fn polkit_decides_a_control_call_from_a_scribe_member() {
        assert!(is_root(), "run as root");
        let daemon = Daemon::start_authorised(
            scribe_test_support::tempdir().unwrap(),
            "caution",
            NO_GROUP,
            Box::new(FakeSensor::from_observations(vec![])),
            scribe_daemon::elevation::os(),
        )
        .await;
        open_up(&daemon);

        write_rule(false);
        let refused = mode_as_user(&daemon, "alert");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success(),
            "allowed without a rule: {stderr}"
        );
        assert!(stderr.contains("no authentication agent"), "{stderr}");

        write_rule(true);
        let allowed = mode_as_user(&daemon, "alert");
        write_rule(false);
        assert!(
            allowed.status.success(),
            "refused with the rule: {}",
            String::from_utf8_lossy(&allowed.stderr)
        );

        let dir = daemon.stop().await;
        let audits = audits(dir.path()).await;
        assert!(
            has(&audits, &format!("refused SetMode from {USER} (")),
            "{audits:#?}"
        );
        assert!(has(&audits, "elevated=polkit)"), "{audits:#?}");
        assert!(has(&audits, "mode set to alert"), "{audits:#?}");
    }
}
