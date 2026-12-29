//! The one write the helper makes in a person's home: taking a key they asked removed out of their
//! `authorized_keys` (`enforce/ssh.rs`).
//!
//! The service runs with `ProtectHome=read-only`, so every home is read-only to the helper and that
//! write failed (BB-235). [`writable`] keeps it that way: the write runs on a thread with a mount view
//! of its own, in which that ONE home is writable (bound onto itself, every other home still read-only);
//! the view ends with the thread, and no other thread ever sees it. WHY not `ProtectHome=no` or `ReadWritePaths=/home`: either would leave
//! every home writable to a root service for good.
//!
//! Usage:
//!
//! ```text
//! let gone = home_write::writable(&account.home, || ssh_keys::remove_key(&account, &path, fingerprint))?;
//! ```
//!
//! A file system that is read-only itself (a read-only disk) stays so: the write then fails and says why.

use std::path::Path;

use super::sandbox::system;

/// Whether *path* is on a mount that is read-only to this thread.
fn read_only(path: &str) -> Result<bool, String> {
    let name = std::ffi::CString::new(path).map_err(|error| format!("{path}: {error}"))?;
    // SAFETY: statvfs is plain data, and the path is NUL-terminated and outlives the call.
    let mut facts: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(name.as_ptr(), &mut facts) } != 0 {
        return Err(format!("{path}: {}", std::io::Error::last_os_error()));
    }
    Ok(facts.f_flag & libc::ST_RDONLY != 0)
}

/// Runs *work* where *home* can be written: here when it already can, else on a thread whose own mount
/// view has that one home writable. An error says what could not be opened; *work* did not run then.
pub fn writable<T: Send>(home: &Path, work: impl FnOnce() -> Result<T, String> + Send) -> Result<T, String> {
    let real = home.canonicalize().map_err(|error| format!("{}: {error}", home.display()))?;
    let place = real.to_str().ok_or_else(|| format!("{} is not text", home.display()))?;
    if !read_only(place)? {
        return work();
    }
    std::thread::scope(|scope| {
        scope.spawn(|| {
            system::own_mount_namespace()?;
            system::make_root_slave()?;   // nothing changed here reaches the service's own view
            system::bind_self(place)?;
            system::remount_writable(place)?;
            work()
        }).join().unwrap_or_else(|_| Err("the write ended unexpectedly".into()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::ssh_keys::{self, Account};
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    /// BB-235, on the real kernel: a home read-only to the helper, as `ProtectHome=read-only` makes it.
    #[test]
    fn a_key_leaves_a_home_that_is_read_only_to_the_helper_and_the_home_stays_so() {
        // SAFETY: geteuid and getuid have no failure mode.
        if unsafe { libc::geteuid() } != 0 {
            assert!(std::env::var("BLACKBOX_REQUIRE_ROOT").as_deref() != Ok("1"), "changing mounts needs root");
            return;
        }
        let home = std::env::temp_dir().join(format!("bb-home-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join("ops/.ssh")).unwrap();
        fs::create_dir_all(home.join("beside")).unwrap();
        let file = home.join("ops/.ssh/authorized_keys");
        let kept = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr other\n";
        fs::write(&file, format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop\n{kept}")).unwrap();
        let account = Account { name: "ops".into(), uid: unsafe { libc::getuid() }, home: home.join("ops") };
        let remove = || ssh_keys::remove_key(&account, &file, "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ");
        // A thread of the test's own, so the read-only home never reaches the machine or another test.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                system::own_mount_namespace().unwrap();
                system::make_root_slave().unwrap();
                let place = home.to_str().unwrap();
                system::bind_self(place).unwrap();
                system::remount_read_only(place).unwrap();
                assert!(remove().unwrap_err().contains("Read-only"), "the home really is read-only here");
                let beside = home.join("beside");   // another home on the same read-only mount
                let shut = || Ok(fs::write(beside.join("x"), b"x").unwrap_err().raw_os_error());
                assert_eq!(writable(&home.join("ops"), shut), Ok(Some(libc::EROFS)), "only that one home opens");
                assert_eq!(writable(&home.join("ops"), remove), Ok(1));
                assert_eq!(fs::read_to_string(&file).unwrap(), kept, "only that key's line went");
                assert_eq!(fs::metadata(&file).unwrap().uid(), account.uid);
                let after = fs::write(home.join("ops/anything"), b"x").unwrap_err();
                assert_eq!(after.raw_os_error(), Some(libc::EROFS), "read-only to the helper again");
            }).join().unwrap();
        });
        fs::remove_dir_all(&home).unwrap();
    }
}
