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

    #[test]
    fn test_bitflags_combination() {
        // Test bitwise operations with bitflags
        let combined = Filesystem::Execute | Filesystem::ReadFile | Filesystem::ReadDir;
        assert_eq!(combined.bits(), 1 | 4 | 8);

        // Test contains
        assert!(combined.contains(Filesystem::Execute));
        assert!(combined.contains(Filesystem::ReadFile));
        assert!(combined.contains(Filesystem::ReadDir));
        assert!(!combined.contains(Filesystem::WriteFile));

        // Test intersection
        let other = Filesystem::WriteFile | Filesystem::ReadFile;
        let intersection = combined & other;
        assert_eq!(intersection, Filesystem::ReadFile);
    }

    #[test]
    fn test_ruleset_with_combined_flags() -> Result<(), Error> {
        let file = path::Path::new("/tmp").join("test_combined.txt");
        fs::write(&file, "test").unwrap();

        let mut ruleset = Ruleset::new()?;
        let mut rule = rule::Path::new("/tmp")?;

        // Use bitwise OR to combine multiple filesystem permissions
        rule.allow(Filesystem::ReadFile | Filesystem::WriteFile)?;

        ruleset.add_rule(rule);
        ruleset.restrict()?;

        // Should be able to read
        assert_eq!(fs::read_to_string(&file).unwrap(), "test");

        Ok(())
    }
}
