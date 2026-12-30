//! Define rules for paths and ports
use crate::{
    Error,
    raw::{
        LANDLOCK_PERMISSION_CAPABILITY_USE, LANDLOCK_PERMISSION_NAMESPACE_USE,
        landlock_capability_attr, landlock_namespace_attr, landlock_net_port_attr,
        landlock_path_beneath_attr, landlock_rule_type, landlock_ruleset_attr,
    },
    ruleset::{
        Capability as CapabilityFlags, Filesystem, NamespaceType, Network, SUPPORTED_FS,
        SUPPORTED_NET,
    },
};
use nix::{
    libc::{O_CLOEXEC, O_PATH},
    sys::stat::{SFlag, fstat},
};
use std::{
    ffi::c_void,
    fs::{self, OpenOptions},
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path, ptr,
};

/// A trait for implementing Landlock rules.
pub trait Rule: Send + Sync {
    /// Get the raw pointer to the attribute
    fn raw(&self) -> *const c_void;

    /// Get the type.
    fn rule_type(&self) -> landlock_rule_type;

    fn update(&self, attr: &mut landlock_ruleset_attr);
}

/// A path rule defines a policy for a directory, and all items within it.
pub struct Path {
    /// The internal attribute.
    pub(crate) attr: landlock_path_beneath_attr,

    /// The FD, so that it remains alive until consumed by the Ruleset.
    _parent: OwnedFd,
}
impl Path {
    /// Create a new rule for the provided path. If the path does not exist,
    /// it is assumed to be a directory and created.
    ///
    /// Landlock does not apply to files, so passing a file will apply
    /// the rules to the file's parent directory
    ///
    /// ## Errors
    ///
    /// If the path could not be opened.
    pub fn new(path: impl Into<path::PathBuf>) -> Result<Self, Error> {
        let path = path.into();

        let directory = Self::open_o_path(&path)?;
        let stat = fstat(directory.as_fd())?;
        if SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFDIR) {
            return Ok(Self {
                attr: landlock_path_beneath_attr {
                    allowed_access: 0,
                    parent_fd: directory.as_raw_fd(),
                },
                _parent: directory,
            });
        }
        // Landlock does not apply to files, so use the parent directory.
        let parent = path
            .parent()
            .ok_or_else(|| Error::Io(io::ErrorKind::InvalidInput.into()))?;
        let directory = Self::open_o_path(parent)?;
        Ok(Self {
            attr: landlock_path_beneath_attr {
                allowed_access: 0,
                parent_fd: directory.as_raw_fd(),
            },
            _parent: directory,
        })
    }

    /// Open `path` with `O_PATH`, creating it as a directory if it does not
    /// exist.
    fn open_o_path(path: &path::Path) -> Result<OwnedFd, Error> {
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(O_PATH | O_CLOEXEC)
                .open(path)
        };
        match open() {
            Ok(fd) => Ok(OwnedFd::from(fd)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = fs::create_dir_all(path);
                Ok(OwnedFd::from(open()?))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Create a new Path Rule with an existing set of attributes.
    ///
    /// ## Errors
    ///
    /// If the rule could not be created, or any of the attributes are not supported.
    pub fn new_with(
        path: impl Into<path::PathBuf>,
        allowed: impl IntoIterator<Item = Filesystem>,
    ) -> Result<Self, Error> {
        let mut rule = Self::new(path)?;
        for attr in allowed {
            rule.allow(attr)?;
        }
        Ok(rule)
    }

    /// Allow a filesystem rule for the path.
    ///
    /// Unsupported bits are stripped
    ///
    /// ## Errors
    ///
    /// If all rules in the attr are unsupported
    pub fn allow_mask(&mut self, attr: Filesystem) -> Result<(), Error> {
        let masked = attr & *SUPPORTED_FS;
        if masked.is_empty() {
            return Err(Error::Unsupported);
        }
        self.attr.allowed_access |= masked.bits();
        Ok(())
    }

    /// Allow a filesystem rule for the path.
    ///
    /// ## Errors
    ///
    /// If any bit of is unsupported.
    pub fn allow(&mut self, attr: Filesystem) -> Result<(), Error> {
        if (attr & !*SUPPORTED_FS) == Filesystem::None {
            self.attr.allowed_access |= attr.bits();
            Ok(())
        } else {
            Err(Error::Unsupported)
        }
    }
}
impl Rule for Path {
    fn raw(&self) -> *const c_void {
        ptr::from_ref(&self.attr).cast()
    }

    fn rule_type(&self) -> landlock_rule_type {
        landlock_rule_type::LANDLOCK_RULE_PATH_BENEATH
    }

    fn update(&self, attr: &mut landlock_ruleset_attr) {
        attr.handled_access_fs |= self.attr.allowed_access;
    }
}

/// A rule for Networking
pub struct Net {
    /// The internal attribute
    pub(crate) attr: landlock_net_port_attr,
}
impl Net {
    /// Create a new rule for the port.
    #[must_use]
    pub const fn new(port: u16) -> Self {
        let attr = landlock_net_port_attr {
            allowed_access: 0,
            port: port as u64,
        };
        Self { attr }
    }

    /// Create a new Path Rule with an existing set of attributes.
    ///
    /// ## Errors
    ///
    /// If any of the attributes are not supported.
    pub fn new_with(port: u16, allowed: impl IntoIterator<Item = Network>) -> Result<Self, Error> {
        let mut rule = Self::new(port);
        for attr in allowed {
            rule.allow(attr)?;
        }
        Ok(rule)
    }

    /// Allow a networking attribute for the port.
    ///
    /// Unsupported bits are stripped
    ///
    /// ## Errors
    ///
    /// If all bits are unsupported.
    pub fn allow_mask(&mut self, attr: Network) -> Result<(), Error> {
        let masked = attr & *SUPPORTED_NET;
        if masked.is_empty() {
            return Err(Error::Unsupported);
        }
        self.attr.allowed_access |= masked.bits();
        Ok(())
    }

    /// Allow a networking attribute for the port.
    ///
    /// ## Errors
    ///
    /// If any bit of `attr` is unsupported by the running kernel's Landlock
    /// ABI. In that case nothing is added. Use [`Net::allow_mask`] to strip
    /// unsupported bits instead of rejecting the whole set.
    pub fn allow(&mut self, attr: Network) -> Result<(), Error> {
        if (attr & !*SUPPORTED_NET) == Network::None {
            self.attr.allowed_access |= attr.bits();
            Ok(())
        } else {
            Err(Error::Unsupported)
        }
    }
}
impl Rule for Net {
    fn raw(&self) -> *const c_void {
        ptr::from_ref(&self.attr).cast()
    }

    fn rule_type(&self) -> landlock_rule_type {
        landlock_rule_type::LANDLOCK_RULE_NET_PORT
    }

    fn update(&self, attr: &mut landlock_ruleset_attr) {
        attr.handled_access_net |= self.attr.allowed_access;
    }
}

/// A rule for namespace types
pub struct Namespace {
    /// The internal attribute.
    pub(crate) attr: landlock_namespace_attr,
}
impl Namespace {
    /// Create a new rule allowing the given namespace types
    #[must_use]
    pub const fn new(types: NamespaceType) -> Self {
        let attr = landlock_namespace_attr {
            permissions: LANDLOCK_PERMISSION_NAMESPACE_USE,
            allowed_namespace_types: types.bits(),
            quiet_namespace_types: 0,
        };
        Self { attr }
    }
}
impl Rule for Namespace {
    fn raw(&self) -> *const c_void {
        ptr::from_ref(&self.attr).cast()
    }

    fn rule_type(&self) -> landlock_rule_type {
        landlock_rule_type::LANDLOCK_RULE_NAMESPACE
    }

    fn update(&self, attr: &mut landlock_ruleset_attr) {
        attr.handled_permissions |= self.attr.permissions;
    }
}

/// A rule for Linux capabilities
pub struct Capability {
    /// The internal attribute.
    pub(crate) attr: landlock_capability_attr,
}
impl Capability {
    /// Create a new rule allowing the given capabilities
    #[must_use]
    pub const fn new(caps: CapabilityFlags) -> Self {
        let attr = landlock_capability_attr {
            permissions: LANDLOCK_PERMISSION_CAPABILITY_USE,
            allowed_capabilities: caps.bits(),
            quiet_capabilities: 0,
        };
        Self { attr }
    }
}
impl Rule for Capability {
    fn raw(&self) -> *const c_void {
        ptr::from_ref(&self.attr).cast()
    }

    fn rule_type(&self) -> landlock_rule_type {
        landlock_rule_type::LANDLOCK_RULE_CAPABILITY
    }

    fn update(&self, attr: &mut landlock_ruleset_attr) {
        attr.handled_permissions |= self.attr.permissions;
    }
}
