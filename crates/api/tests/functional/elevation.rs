//! The access policy's elevation decisions (ui-spec 2.4) with fake authorisers: who is asked,
//! what the OS's answer turns into, and what the client sees of a refusal.

use std::sync::Mutex;

use scribe_api::access::{
    Access, AccessPolicy, AuthFuture, Authoriser, Caller, Elevation, Refusal, Verdict,
};
use scribe_api::elevation::{refusal_of, MAX_PROOF, PROOF_KEY, REFUSAL_KEY};
use tonic::metadata::MetadataValue;
use tonic::{Code, Request};

/// Answers `verdict` and notes each question.
struct Fake {
    verdict: Verdict,
    asked: Mutex<Vec<(String, Option<Vec<u8>>)>>,
}

impl Fake {
    fn new(verdict: Verdict) -> Self {
        Self {
            verdict,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<(String, Option<Vec<u8>>)> {
        self.asked.lock().unwrap().clone()
    }
}

impl Authoriser for Fake {
    fn authorise<'a>(&'a self, caller: &'a Caller, proof: Option<&'a [u8]>) -> AuthFuture<'a> {
        self.asked
            .lock()
            .unwrap()
            .push((caller.user.clone(), proof.map(<[u8]>::to_vec)));
        let verdict = self.verdict.clone();
        Box::pin(async move { verdict })
    }
}

fn caller(user: &str, privileged: bool, groups: &[&str]) -> Caller {
    Caller {
        user: user.into(),
        uid: Some(if privileged { 0 } else { 1000 }),
        pid: Some(4242),
        privileged,
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        start_time: Some(987_654),
        ..Caller::default()
    }
}

fn request(caller: Caller) -> Request<()> {
    let mut request = Request::new(());
    request.extensions_mut().insert(caller);
    request
}

fn with_proof(caller: Caller, proof: &[u8]) -> Request<()> {
    let mut request = request(caller);
    request
        .metadata_mut()
        .insert_bin(PROOF_KEY, MetadataValue::from_bytes(proof));
    request
}

#[tokio::test]
async fn root_and_admin_members_are_never_asked() {
    let policy = AccessPolicy::default();
    let fake = Fake::new(Verdict::Refused(Refusal::Denied, "no".into()));
    for c in [
        caller("root", true, &[]),
        caller("alice", false, &["staff", "scribe-admin"]),
    ] {
        let request = request(c.clone());
        let grant = policy
            .authorise(&request, Access::Control, Some(&fake))
            .await
            .unwrap();
        assert_eq!(grant.elevated, None);
        assert_eq!(grant.describe(), c.describe());
    }
    assert!(fake.asked().is_empty());
}

#[tokio::test]
async fn read_calls_never_ask() {
    let fake = Fake::new(Verdict::Refused(Refusal::Denied, "no".into()));
    let request = request(caller("bob", false, &["scribe"]));
    let grant = AccessPolicy::default()
        .authorise(&request, Access::Read, Some(&fake))
        .await
        .unwrap();
    assert_eq!(grant.elevated, None);
    assert!(fake.asked().is_empty());
}

#[tokio::test]
async fn a_scribe_member_is_allowed_when_the_os_says_yes() {
    let fake = Fake::new(Verdict::Allowed(Elevation::Polkit));
    let request = request(caller("bob", false, &["scribe"]));
    let grant = AccessPolicy::default()
        .authorise(&request, Access::Control, Some(&fake))
        .await
        .unwrap();
    assert_eq!(grant.elevated, Some(Elevation::Polkit));
    assert_eq!(
        grant.describe(),
        "bob (uid 1000, pid 4242, elevated=polkit)"
    );
    assert_eq!(fake.asked(), [("bob".to_owned(), None)]);
}

#[tokio::test]
async fn a_refusal_is_permission_denied_with_its_kind() {
    for kind in Refusal::ALL {
        let fake = Fake::new(Verdict::Refused(kind, "the OS said so".into()));
        let request = request(caller("bob", false, &["scribe"]));
        let err = AccessPolicy::default()
            .authorise(&request, Access::Control, Some(&fake))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        assert_eq!(
            err.message(),
            "permission denied: bob is not root and not in the scribe-admin group, and the OS said so"
        );
        assert_eq!(refusal_of(&err), Some(kind));
        assert_eq!(
            err.metadata().get(REFUSAL_KEY).unwrap().to_str().unwrap(),
            kind.as_str()
        );
    }
}

#[tokio::test]
async fn without_an_authoriser_the_refusal_is_as_before() {
    let request = request(caller("bob", false, &["scribe"]));
    let policy = AccessPolicy::default();
    let err = policy
        .authorise(&request, Access::Control, None)
        .await
        .unwrap_err();
    let before = policy.check(&request, Access::Control).unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert_eq!(err.message(), before.message());
    assert_eq!(refusal_of(&err), None);
}

#[tokio::test]
async fn the_proof_is_handed_over_and_a_large_one_refused_unasked() {
    let fake = Fake::new(Verdict::Allowed(Elevation::Authorization));
    let policy = AccessPolicy::default();
    let form = [9u8; 32];
    let request = with_proof(caller("bob", false, &["scribe"]), &form);
    let grant = policy
        .authorise(&request, Access::Control, Some(&fake))
        .await
        .unwrap();
    assert_eq!(grant.elevated, Some(Elevation::Authorization));
    assert_eq!(fake.asked(), [("bob".to_owned(), Some(form.to_vec()))]);

    let large = with_proof(caller("bob", false, &["scribe"]), &[1u8; MAX_PROOF + 1]);
    let err = policy
        .authorise(&large, Access::Control, Some(&fake))
        .await
        .unwrap_err();
    assert_eq!(refusal_of(&err), Some(Refusal::NoProof));
    assert_eq!(fake.asked().len(), 1, "not asked about the large one");
}

#[tokio::test]
async fn a_uac_elevated_administrator_is_noted_but_not_asked() {
    let fake = Fake::new(Verdict::Refused(Refusal::Denied, "no".into()));
    let admin = Caller {
        uac: true,
        ..caller(r"PC\alice", true, &["Administrators"])
    };
    let request = request(admin);
    let policy = AccessPolicy::default();
    let grant = policy
        .authorise(&request, Access::Control, Some(&fake))
        .await
        .unwrap();
    assert_eq!(grant.elevated, Some(Elevation::Uac));
    assert!(grant.describe().ends_with("elevated=uac)"));
    let read = policy
        .authorise(&request, Access::Read, Some(&fake))
        .await
        .unwrap();
    assert_eq!(read.elevated, None, "only control calls are elevated");
    assert!(fake.asked().is_empty());
}

#[tokio::test]
async fn a_request_without_an_identity_is_unauthenticated() {
    let fake = Fake::new(Verdict::Allowed(Elevation::Polkit));
    let err = AccessPolicy::default()
        .authorise(&Request::new(()), Access::Control, Some(&fake))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert!(fake.asked().is_empty());
}

#[test]
fn refusal_kinds_read_back_and_say_whether_to_retry() {
    for kind in Refusal::ALL {
        assert_eq!(Refusal::parse(kind.as_str()), Some(kind));
        assert_eq!(kind.may_retry(), kind != Refusal::Unavailable, "{kind}");
    }
    assert_eq!(Refusal::parse("maybe"), None);
    assert_eq!(Elevation::Authorization.to_string(), "authorization");
}

#[cfg(unix)]
#[test]
fn the_start_time_is_field_22_of_proc_stat() {
    use scribe_api::unix::parse_start_time;
    let fields = |comm: &str| {
        format!(
            "4242 ({comm}) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 200 18446744073709551615"
        )
    };
    assert_eq!(parse_start_time(&fields("scribe")), Some(987_654));
    // A name with spaces and parentheses doesn't shift the fields.
    assert_eq!(parse_start_time(&fields("a) (b c")), Some(987_654));
    assert_eq!(parse_start_time("4242 (cut"), None);
    assert_eq!(parse_start_time("4242 (x) S 1"), None);
}

#[cfg(target_os = "linux")]
#[test]
fn the_connection_records_the_start_time_on_linux() {
    let me = scribe_api::unix::identify(
        scribe_api::unix::current_uid(),
        // SAFETY: getgid has no preconditions.
        unsafe { libc::getgid() },
        Some(std::process::id() as i32),
    );
    assert!(me.start_time.is_some_and(|t| t > 0), "{me:?}");
}
