//! Temporary directories and files for tests, private whatever the umask.
//!
//! `tempfile::tempdir()` and `std::fs::write` leave the mode to the umask, so under umask `002`
//! (Ubuntu's default for an account with its own group) folders are `0775` and files `0664`.
//! scribe refuses group-writable folders and config files for its socket, keys, config and
//! `data_dir`, so those tests failed on such a machine while passing on macOS and the CI runners
//! (umask `022`).

use std::io;
use std::path::Path;

/// A new temporary directory that only its owner can enter (`0700` on Unix, whatever the umask);
/// removed when dropped. Use it instead of `tempfile::tempdir()`, which clippy refuses here
/// (`clippy.toml`).
pub fn tempdir() -> io::Result<tempfile::TempDir> {
    // Only Unix changes it (the mode); elsewhere `mut` would be unused.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

/// Write `contents` to `path` like `std::fs::write`, but a new file is `0600` on Unix whatever the
/// umask. An existing file keeps its mode. For config files scribed reads, which it refuses when
/// group-writable.
pub fn write_private(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents.as_ref())
}
