//! Create a Landlock policy to enforce upon the current thread.

use crate::rule::{Net, Path};
#[allow(clippy::wildcard_imports)]
use crate::{Error, abi, raw::*, rule::Rule};
use nix::{
    errno::Errno,
    libc::{PR_SET_NO_NEW_PRIVS, prctl},
};
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::PathBuf,
    ptr,
    sync::LazyLock,
};

/// The bitset of supported flags.
#[allow(
    clippy::unwrap_used,
    reason = "We only check ABI after a guarded ABI call to make the object"
)]
pub(crate) static SUPPORTED_FLAGS: LazyLock<u32> = LazyLock::new(|| {
    let mut supported = (1u32 << 5) - 1;
    let abi = abi().unwrap_or(0);
    if abi < 7 {
        supported &= !(LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
            | LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
            | LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF);
    }
    if abi < 8 {
        supported &= !LANDLOCK_RESTRICT_SELF_TSYNC;
    }
    if abi < 11 {
        supported &= !LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS;
    }
    if abi == 0 {
        supported = 0;
    }
    supported
});

/// The bitset of supported fs operations.
#[allow(
    clippy::unwrap_used,
    reason = "We only check ABI after a guarded ABI call to make the object"
)]
pub(crate) static SUPPORTED_FS: LazyLock<u64> = LazyLock::new(|| {
    let mut supported = (1u64 << 17) - 1;
    let abi = abi().unwrap_or(0);
    if abi < 9 {
        supported &= !LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    }
    if abi < 5 {
        supported &= !LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    if abi < 3 {
        supported &= !LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi < 2 {
        supported &= !LANDLOCK_ACCESS_FS_REFER;
    }
    if abi == 0 {
        supported = 0;
    }
    supported
});

/// The bitset of supported network operations.
#[allow(
    clippy::unwrap_used,
    reason = "We only check ABI after a guarded ABI call to make the object"
)]
pub(crate) static SUPPORTED_NET: LazyLock<u64> = LazyLock::new(|| {
    let mut supported = (1u64 << 4) - 1;
    let abi = abi().unwrap_or(0);
    if abi < 10 {
        supported &= !(LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP);
    }
    if abi < 4 {
        supported &= !(LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP);
    }
    if abi == 0 {
        supported = 0;
    }
    supported
});

/// The bitset of supported scoping operations.
#[allow(
    clippy::unwrap_used,
    reason = "We only check ABI after a guarded ABI call to make the object"
)]
static SUPPORTED_SCOPE: LazyLock<u64> = LazyLock::new(|| {
    let mut supported = (1u64 << 2) - 1;
    let abi = abi().unwrap_or(0);
    if abi < 6 {
        supported &= !(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL);
    }
    if abi == 0 {
        supported = 0;
    }
    supported
});

/// The bitset of supported permission categories
#[allow(clippy::unwrap_used)]
static SUPPORTED_PERMISSIONS: LazyLock<u64> = LazyLock::new(|| {
    let mut supported = (1u64 << 2) - 1;
    let abi = abi().unwrap_or(0);
    if abi < 12 {
        supported = 0;
    }
    supported
});

/// Filesystem Operations
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Filesystem {
    Execute = 1,
    WriteFile = 2,
    ReadFile = 4,
    ReadDir = 8,
    RemoveDir = 16,
    RemoveFile = 32,
    MakeChar = 64,
    MakeDir = 128,
    MakeReg = 256,
    MakeSock = 512,
    MakeFifo = 1024,
    MakeBlock = 2048,
    MakeSym = 4096,
    Refer = 8192,
    Truncate = 16384,
    Ioctl = 32768,
    Unix = 65536,
}
impl Filesystem {
    /// Get the raw definition
    pub(crate) fn raw(self) -> u64 {
        match self {
            Self::Execute => LANDLOCK_ACCESS_FS_EXECUTE,
            Self::WriteFile => LANDLOCK_ACCESS_FS_WRITE_FILE,
            Self::ReadFile => LANDLOCK_ACCESS_FS_READ_FILE,
            Self::ReadDir => LANDLOCK_ACCESS_FS_READ_DIR,
            Self::RemoveDir => LANDLOCK_ACCESS_FS_REMOVE_DIR,
            Self::RemoveFile => LANDLOCK_ACCESS_FS_REMOVE_FILE,
            Self::MakeChar => LANDLOCK_ACCESS_FS_MAKE_CHAR,
            Self::MakeDir => LANDLOCK_ACCESS_FS_MAKE_DIR,
            Self::MakeReg => LANDLOCK_ACCESS_FS_MAKE_REG,
            Self::MakeSock => LANDLOCK_ACCESS_FS_MAKE_SOCK,
            Self::MakeFifo => LANDLOCK_ACCESS_FS_MAKE_FIFO,
            Self::MakeBlock => LANDLOCK_ACCESS_FS_MAKE_BLOCK,
            Self::MakeSym => LANDLOCK_ACCESS_FS_MAKE_SYM,
            Self::Refer => LANDLOCK_ACCESS_FS_REFER,
            Self::Truncate => LANDLOCK_ACCESS_FS_TRUNCATE,
            Self::Ioctl => LANDLOCK_ACCESS_FS_IOCTL_DEV,
            Self::Unix => LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
        }
    }

    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_FS & self.raw()) != 0
    }
}

/// Network Operations
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Network {
    BindTCP = 1,
    ConnectTCP = 2,
    BindUDP = 4,
    SendUDP = 8,
}
impl Network {
    /// Get the raw definition
    pub(crate) fn raw(self) -> u64 {
        match self {
            Self::BindTCP => LANDLOCK_ACCESS_NET_BIND_TCP,
            Self::ConnectTCP => LANDLOCK_ACCESS_NET_CONNECT_TCP,
            Self::BindUDP => LANDLOCK_ACCESS_NET_BIND_UDP,
            Self::SendUDP => LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP,
        }
    }

    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_NET & self.raw()) != 0
    }
}

/// Scoping Operations
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Scope {
    NoSockets = 1,
    NoSignals = 2,
}
impl Scope {
    /// Get the raw definition
    pub(crate) fn raw(self) -> u64 {
        match self {
            Self::NoSockets => LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
            Self::NoSignals => LANDLOCK_SCOPE_SIGNAL,
        }
    }

    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_SCOPE & self.raw()) != 0
    }
}

/// Permission Categories
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Permission {
    /// Restrict use of namespace types
    NamespaceUse = 1,
    /// Restrict use of Linux capabilities
    CapabilityUse = 2,
}
impl Permission {
    /// Get the raw definition
    pub(crate) fn raw(self) -> u64 {
        match self {
            Self::NamespaceUse => LANDLOCK_PERMISSION_NAMESPACE_USE,
            Self::CapabilityUse => LANDLOCK_PERMISSION_CAPABILITY_USE,
        }
    }

    /// Check if a given permission is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_PERMISSIONS & self.raw()) != 0
    }
}

/// Ruleset Flags
#[derive(Clone, Copy, Hash, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Flag {
    /// Disable logging for the process invoking the policy, and its children.
    LogSameExecOff = 1,

    /// Enable logging for the process invoking the policy, and its children.
    LogSameExecOn = 2,

    /// Disable logging for nested Landlock policies
    LogSubdomainsOff = 4,

    /// Enforce thread sync when invoking the policy.
    TSync = 8,

    /// Prevent new privileges after installing the policy
    NoNewPrivs = 16,
}
impl Flag {
    /// Get the raw definition
    pub(crate) fn raw(self) -> u32 {
        match self {
            Self::LogSameExecOff => LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF,
            Self::LogSameExecOn => LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON,
            Self::LogSubdomainsOff => LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF,
            Self::TSync => LANDLOCK_RESTRICT_SELF_TSYNC,
            Self::NoNewPrivs => LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS,
        }
    }

    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_FLAGS & self.raw()) != 0
    }
}

/// A Landlock Ruleset.
#[allow(
    clippy::non_send_fields_in_send_ty,
    reason = "rules are wrapped in a Mutex"
)]
pub struct Ruleset {
    /// The attribute used to build the ruleset.
    attr: landlock_ruleset_attr,

    /// Flags to pass to the final restrict call
    flags: u32,

    /// The rules to apply
    rules: Vec<(Box<dyn Rule>, bool)>,
}
impl Ruleset {
    /// Construct a new attribute for a ruleset.
    ///
    /// These are overarching attributes for the entire policy.
    ///
    /// ## Errors
    ///
    /// If Landlock in not supported, or disabled.
    pub fn new() -> Result<Self, Error> {
        if let Err(e) = abi() {
            Err(Error::Errno(e))
        } else {
            let attr = landlock_ruleset_attr {
                handled_access_fs: 0,
                handled_access_net: 0,
                scoped: 0,
                quiet_access_fs: 0,
                quiet_access_net: 0,
                quiet_scoped: 0,
                handled_permissions: 0,
            };
            Ok(Self {
                attr,
                flags: 0,
                rules: Vec::new(),
            })
        }
    }

    /// Add a Filesystem Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    fn new_fs(&mut self, attr: Filesystem, quiet: bool) -> Result<(), Error> {
        let raw = attr.raw();
        if (*SUPPORTED_FS & raw) == 0 {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_access_fs |= raw;
            }
            self.attr.handled_access_fs |= raw;
            Ok(())
        }
    }

    /// Add a Filesystem Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handled_fs(&mut self, attr: Filesystem) -> Result<(), Error> {
        self.new_fs(attr, false)
    }

    /// Add a Filesystem Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handled_fs_quiet(&mut self, attr: Filesystem) -> Result<(), Error> {
        self.new_fs(attr, true)
    }

    /// Add multiple Filesystem Attributes to handle.
    ///
    /// ## Errors
    ///
    /// If any attribute is unsupported.
    pub fn batch_fs(&mut self, attrs: impl IntoIterator<Item = Filesystem>) -> Result<(), Error> {
        for attr in attrs {
            self.handled_fs(attr)?;
        }
        Ok(())
    }

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    fn net(&mut self, attr: Network, quiet: bool) -> Result<(), Error> {
        let raw = attr.raw();
        if (*SUPPORTED_NET & raw) == 0 {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_access_net |= raw;
            }
            self.attr.handled_access_net |= raw;
            Ok(())
        }
    }

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handle_net(&mut self, attr: Network) -> Result<(), Error> {
        self.net(attr, false)
    }

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handle_net_quiet(&mut self, attr: Network) -> Result<(), Error> {
        self.net(attr, true)
    }

    /// Add multiple Network Attributes to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    pub fn batch_net(&mut self, attrs: impl IntoIterator<Item = Network>) -> Result<(), Error> {
        for attr in attrs {
            self.handle_net(attr)?;
        }
        Ok(())
    }

    /// Add a Scoping rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the scope is unsupported
    fn scope(&mut self, scope: Scope, quiet: bool) -> Result<(), Error> {
        let raw = scope.raw();
        if (*SUPPORTED_SCOPE & raw) == 0 {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_scoped |= raw;
            }
            self.attr.scoped |= raw;
            Ok(())
        }
    }

    /// Add a Scope rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn add_scope(&mut self, attr: Scope) -> Result<(), Error> {
        self.scope(attr, false)
    }

    /// Add a Scope rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn add_scope_quiet(&mut self, attr: Scope) -> Result<(), Error> {
        self.scope(attr, true)
    }

    /// Batch Scope rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    pub fn batch_scope(&mut self, attrs: impl IntoIterator<Item = Scope>) -> Result<(), Error> {
        for attr in attrs {
            self.add_scope(attr)?;
        }
        Ok(())
    }

    /// Add a Permission category to handle
    ///
    /// ## Errors
    ///
    /// If the permission is unsupported.
    pub fn add_permission(&mut self, attr: Permission) -> Result<(), Error> {
        let raw = attr.raw();
        if (*SUPPORTED_PERMISSIONS & raw) == 0 {
            Err(Error::Unsupported)
        } else {
            self.attr.handled_permissions |= raw;
            Ok(())
        }
    }

    /// Add a new rule to the policy.
    pub fn add_rule(&mut self, rule: impl Rule + 'static) {
        rule.update(&mut self.attr);
        self.rules.push((Box::new(rule), false));
    }

    /// Add a new rule to the policy.
    pub fn add_rule_quiet(&mut self, rule: impl Rule + 'static) {
        rule.update(&mut self.attr);
        self.rules.push((Box::new(rule), true));
    }

    /// Add the same set of attribute to multiple paths
    ///
    /// ## Errors
    ///
    /// If any of the paths/attributes are unsupported.
    pub fn multi_path(
        &mut self,
        paths: impl IntoIterator<Item = impl Into<PathBuf>>,
        attrs: impl IntoIterator<Item = Filesystem>,
    ) -> Result<(), Error> {
        let attrs: Vec<Filesystem> = attrs.into_iter().collect();
        for path in paths {
            self.add_rule(Path::new_with(path, attrs.iter().copied())?);
        }
        Ok(())
    }

    /// Add the same set of attribute to multiple paths
    ///
    /// ## Errors
    ///
    /// If any of the paths/attributes are unsupported.
    pub fn multi_port(
        &mut self,
        ports: impl IntoIterator<Item = u16>,
        attrs: impl IntoIterator<Item = Network>,
    ) -> Result<(), Error> {
        let attrs: Vec<Network> = attrs.into_iter().collect();
        for port in ports {
            self.add_rule(Net::new_with(port, attrs.iter().copied())?);
        }
        Ok(())
    }

    /// Add a new flag to the policy.
    ///
    /// ## Errors
    ///
    /// If the flag is unsupported
    pub fn add_flag(&mut self, flag: Flag) -> Result<(), Error> {
        let raw = flag.raw();
        if (*SUPPORTED_FLAGS & raw) == 0 {
            Err(Error::Unsupported)
        } else {
            self.flags |= raw;
            Ok(())
        }
    }

    /// Batch flags to the policy.
    ///
    /// ## Errors
    ///
    /// If the flag is unsupported
    pub fn add_flags(&mut self, attrs: impl IntoIterator<Item = Flag>) -> Result<(), Error> {
        for attr in attrs {
            self.add_flag(attr)?;
        }
        Ok(())
    }

    /// Enforce the policy.
    ///
    /// ## Errors
    ///
    /// If the `restrict_self` call failed.
    #[allow(clippy::cast_possible_truncation)]
    pub fn restrict(self) -> Result<(), Error> {
        let raw_fd = unsafe {
            sys_landlock_create_ruleset(
                ptr::from_ref(&self.attr),
                size_of::<landlock_ruleset_attr>(),
                0,
            ) as i32
        };
        if raw_fd < 0 {
            return Err(Error::Errno(Errno::last()));
        }
        // Take ownership so it is closed when this function returns
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let fd = owned_fd.as_raw_fd();

        for (rule, quiet) in self.rules {
            if unsafe {
                sys_landlock_add_rule(
                    fd,
                    rule.rule_type(),
                    rule.raw(),
                    if quiet { LANDLOCK_ADD_RULE_QUIET } else { 0 },
                )
            } != 0
            {
                return Err(Error::Errno(Errno::last()));
            }
        }

        let flags = self.flags;
        if flags & LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS != 0 {
        } else if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(Error::Errno(Errno::last()));
        }

        if unsafe { sys_landlock_restrict_self(fd, flags) } != 0 {
            Err(Error::Errno(Errno::last()))
        } else {
            Ok(())
        }
    }
}
unsafe impl Send for Ruleset {}
unsafe impl Sync for Ruleset {}
