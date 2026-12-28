//! Use Landlock

use crate::raw::{LANDLOCK_CREATE_RULESET_VERSION, sys_landlock_create_ruleset};
use nix::errno::{self, Errno};
use std::{io, ptr, sync::OnceLock};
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

/// The system's ABI, cached on first use.
static ABI: OnceLock<Result<i64, Errno>> = OnceLock::new();

/// Get the ABI of the running kernel
///
/// ## Errors
/// If Landlock is not running.
pub fn abi() -> Result<i64, Errno> {
    if let Some(result) = ABI.get().copied() {
        return result;
    }
    let result = unsafe {
        let abi = sys_landlock_create_ruleset(ptr::null(), 0, LANDLOCK_CREATE_RULESET_VERSION);
        if abi < 0 { Err(Errno::last()) } else { Ok(abi) }
    };
    // Cache the outcome, successful or not, so repeated calls are cheap.
    let _ = ABI.set(result);
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::{
        Error, abi, rule,
        ruleset::{Filesystem, Ruleset},
    };
    use nix::errno::Errno;
    use std::{env, fs, io, path, process};

    fn test_file(name: &str) -> path::PathBuf {
        env::temp_dir().join(format!("landlock-test-{}-{name}", process::id()))
    }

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
        let file = test_file("denies.txt");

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
        let file = test_file("allows.txt");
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
        let file = test_file("test_combined.txt");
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
