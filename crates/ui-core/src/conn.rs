//! Reaching scribed (ui-spec 2.3): the `scribe-api` client with its server check and limits,
//! reconnecting with back-off (1, 2, 5 s), and the `api_version` check.

use std::path::{Path, PathBuf};
use std::time::Duration;

use scribe_api::pb::scribe_client::ScribeClient;
use scribe_api::pb::{self, StatusRequest};
use scribe_api::{ServerCheck, TransportError, API_VERSION};
use serde::Serialize;
use tonic::transport::Channel;

/// Waits between connection attempts; the last one repeats.
pub const BACKOFF: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

/// How long connecting and each call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an elevated control call may take: past scribed's own call limit (30 s), which holds
/// its polkit prompt, so scribed's answer arrives first.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(40);

/// Counting or deleting history in a large database.
pub const LONG_TIMEOUT: Duration = Duration::from_secs(600);

/// The waits between attempts: each failure moves one step on, success starts again.
#[derive(Debug, Clone)]
pub struct Backoff {
    steps: Vec<Duration>,
    next: usize,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(&BACKOFF)
    }
}

impl Backoff {
    /// Waits from `steps` (tests use shorter ones); at least one step.
    pub fn new(steps: &[Duration]) -> Self {
        assert!(!steps.is_empty(), "a back-off needs a step");
        Self {
            steps: steps.to_vec(),
            next: 0,
        }
    }

    /// How long to wait after a failure.
    pub fn next_wait(&mut self) -> Duration {
        let wait = self.steps[self.next.min(self.steps.len() - 1)];
        self.next = (self.next + 1).min(self.steps.len() - 1);
        wait
    }

    pub fn reset(&mut self) {
        self.next = 0;
    }
}

/// The connection as the status bar and the state pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnState {
    /// Before the first attempt, or while one runs.
    Connecting {
        socket: String,
    },
    Connected {
        socket: String,
    },
    /// "Can't reach scribed": the error and when the next attempt starts.
    Unreachable {
        socket: String,
        error: String,
        retry_in_ms: u64,
    },
    /// The socket can't be opened by this user, or isn't the real scribed: retrying won't help
    /// until something changes, but it is retried at the longest back-off.
    Refused {
        socket: String,
        error: String,
        retry_in_ms: u64,
    },
    /// scribed speaks another protocol version.
    VersionMismatch {
        socket: String,
        daemon_version: String,
        daemon_api: u32,
        our_api: u32,
    },
}

impl ConnState {
    pub fn is_connected(&self) -> bool {
        matches!(self, ConnState::Connected { .. })
    }
}

/// Why opening a session failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// Not running, or the socket is missing: try again later.
    Unreachable(String),
    /// Permission denied, or not the real scribed.
    Refused(String),
    /// Connected, but the protocol versions differ.
    VersionMismatch {
        daemon_version: String,
        daemon_api: u32,
    },
}

impl OpenError {
    /// The state to show while waiting `retry` before the next attempt.
    pub fn state(&self, socket: &Path, retry: Duration) -> ConnState {
        let socket = socket.display().to_string();
        let retry_in_ms = retry.as_millis() as u64;
        match self.clone() {
            OpenError::Unreachable(error) => ConnState::Unreachable {
                socket,
                error,
                retry_in_ms,
            },
            OpenError::Refused(error) => ConnState::Refused {
                socket,
                error,
                retry_in_ms,
            },
            OpenError::VersionMismatch {
                daemon_version,
                daemon_api,
            } => ConnState::VersionMismatch {
                socket,
                daemon_version,
                daemon_api,
                our_api: API_VERSION,
            },
        }
    }
}

/// Why the socket refused this user, and what to do: a group joined during this sign-in (the
/// installers add the person installing) only counts from the next one, on Windows and Linux.
pub const REFUSED_HINT: &str =
    "permission denied: the scribe group may read it. Just added to it? \
     Sign out and back in: a new group counts from the next sign-in";

/// What a transport error means for retrying.
pub fn open_error(e: TransportError) -> OpenError {
    match e {
        TransportError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            OpenError::Refused(REFUSED_HINT.into())
        }
        TransportError::Io { source, .. } => OpenError::Unreachable(source.to_string()),
        TransportError::Connect(detail) => OpenError::Unreachable(detail),
        TransportError::Refused(why) => OpenError::Refused(why),
    }
}

/// A checked connection to scribed.
#[derive(Clone)]
pub struct Session {
    pub socket: PathBuf,
    pub client: ScribeClient<Channel>,
    /// The status read while checking the version.
    pub status: pb::Status,
}

/// Connects to `socket` (accepting a server run by root or by this user, as the CLI does),
/// reads the status and checks `api_version`.
pub async fn open(socket: &Path, timeout: Duration) -> Result<Session, OpenError> {
    let mut client = scribe_api::transport::connect(socket, ServerCheck::RootOrSelf, timeout)
        .await
        .map_err(open_error)?;
    let status = tokio::time::timeout(timeout, client.get_status(StatusRequest {}))
        .await
        .map_err(|_| OpenError::Unreachable("scribed did not answer".into()))?
        .map_err(|e| match e.code() {
            tonic::Code::PermissionDenied => OpenError::Refused(e.message().to_owned()),
            _ => OpenError::Unreachable(e.message().to_owned()),
        })?
        .into_inner();
    if status.api_version != API_VERSION {
        return Err(OpenError::VersionMismatch {
            daemon_version: status.daemon_version,
            daemon_api: status.api_version,
        });
    }
    Ok(Session {
        socket: socket.to_owned(),
        client,
        status,
    })
}
