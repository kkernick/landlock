//! Use Landlock

use crate::raw::{LANDLOCK_CREATE_RULESET_VERSION, sys_landlock_create_ruleset};
use nix::errno::{self, Errno};
use std::{
    io, ptr,
    sync::atomic::{AtomicI64, Ordering},
};
use thiserror::Error;

pub mod raw;
pub mod rule;
pub mod ruleset;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Attribute is unsupported on this ABI")]
    Unsupported,

    #[error("Syscall error: {0}")]
    Errno(#[from] errno::Errno),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// The system's ABI
static ABI: AtomicI64 = AtomicI64::new(i64::MAX);

/// Get the ABI of the running kernel
///
/// ## Errors
/// If Landlock is not running.
pub fn abi() -> Result<i64, Errno> {
    let mut abi = ABI.load(Ordering::Relaxed);
    if abi == i64::MAX {
        abi =
            unsafe { sys_landlock_create_ruleset(ptr::null(), 0, LANDLOCK_CREATE_RULESET_VERSION) };
        if abi < 0 {
            return Err(Errno::last());
        }
        let _ = ABI.compare_exchange(i64::MAX, abi, Ordering::Relaxed, Ordering::Relaxed);
    }
    Ok(abi)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::{
        Error, abi, rule,
        ruleset::{Filesystem, Ruleset},
    };
    use nix::errno::Errno;
    use std::{fs, io, path};

    #[test]
    pub fn get_abi() -> Result<(), Errno> {
        let abi = abi()?;
        println!("ABI: {abi}");
        assert!(abi != 0);
        Ok(())
    }

    #[test]
    fn empty_ruleset_is_rejected() -> Result<(), Error> {
        assert!(Ruleset::new()?.restrict().is_err());
        Ok(())
    }

    #[test]
    fn restrict_denies_read() {
        let file = path::Path::new("/tmp").join("test.txt");

        fs::write(&file, "hello").unwrap();

        let mut ruleset = Ruleset::new().unwrap();
        ruleset.handled_fs(Filesystem::ReadFile).unwrap();

        // No rule grants READ_FILE.
        ruleset.restrict().unwrap();
        let result = fs::read_to_string(&file);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn restrict_allows_read() {
        let file = path::Path::new("/tmp").join("test.txt");
        fs::write(&file, "hello").unwrap();

        let mut ruleset = Ruleset::new().unwrap();
        let mut rule = rule::Path::new("/tmp").unwrap();
        rule.allow(Filesystem::ReadFile).unwrap();
        ruleset.add_rule(rule);
        ruleset.restrict().unwrap();

        assert_eq!(fs::read_to_string(&file).unwrap(), "hello");
    }
}
