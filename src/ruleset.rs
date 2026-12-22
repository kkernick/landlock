//! Create a Landlock policy to enforce upon the current thread.

use crate::rule::{Net, Path};
#[allow(clippy::wildcard_imports)]
use crate::{Error, abi, raw::*, rule::Rule};
use nix::{
    errno::Errno,
    libc::{PR_SET_NO_NEW_PRIVS, prctl},
};
use serde::{Deserialize, Serialize};
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::PathBuf,
    ptr,
    sync::LazyLock,
};

/// The bitset of supported flags.
pub(crate) static SUPPORTED_FLAGS: LazyLock<Flag> = LazyLock::new(|| {
    let mut supported = Flag::all();
    let abi = abi().unwrap_or(0);
    if abi < 7 {
        supported -= Flag::LogSameExecOff | Flag::LogSameExecOn | Flag::LogSubdomainsOff;
    }
    if abi < 8 {
        supported -= Flag::TSync;
    }
    if abi < 11 {
        supported -= Flag::NoNewPrivs;
    }
    if abi == 0 {
        supported = Flag::None;
    }
    supported
});

/// The bitset of supported fs operations.
pub(crate) static SUPPORTED_FS: LazyLock<Filesystem> = LazyLock::new(|| {
    let mut supported = Filesystem::all();
    let abi = abi().unwrap_or(0);
    if abi < 9 {
        supported -= Filesystem::Unix;
    }
    if abi < 5 {
        supported -= Filesystem::Ioctl;
    }
    if abi < 3 {
        supported -= Filesystem::Truncate;
    }
    if abi < 2 {
        supported -= Filesystem::Refer;
    }
    if abi == 0 {
        supported = Filesystem::None;
    }
    supported
});

/// The bitset of supported network operations.
pub(crate) static SUPPORTED_NET: LazyLock<Network> = LazyLock::new(|| {
    let mut supported = Network::all();
    let abi = abi().unwrap_or(0);
    if abi < 10 {
        supported -= Network::BindUDP | Network::SendUDP;
    }
    if abi < 4 {
        supported -= Network::BindTCP | Network::ConnectTCP;
    }
    if abi == 0 {
        supported = Network::None;
    }
    supported
});

/// The bitset of supported scoping operations.
static SUPPORTED_SCOPE: LazyLock<Scope> = LazyLock::new(|| {
    let mut supported = Scope::all();
    let abi = abi().unwrap_or(0);
    if abi < 6 {
        supported -= Scope::NoSockets | Scope::NoSignals;
    }
    if abi == 0 {
        supported = Scope::None;
    }
    supported
});

/// The bitset of supported permission categories
static SUPPORTED_PERMISSIONS: LazyLock<Permission> = LazyLock::new(|| {
    let mut supported = Permission::all();
    let abi = abi().unwrap_or(0);
    if abi < 12 {
        supported = Permission::None;
    }
    supported
});

bitflags::bitflags! {
    /// Filesystem Operations
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Filesystem: u64 {
        const None = 0;
        /// LANDLOCK_ACCESS_FS_EXECUTE
        const Execute = 1 << 0;
        /// LANDLOCK_ACCESS_FS_WRITE_FILE
        const WriteFile = 1 << 1;
        /// LANDLOCK_ACCESS_FS_READ_FILE
        const ReadFile = 1 << 2;
        /// LANDLOCK_ACCESS_FS_READ_DIR
        const ReadDir = 1 << 3;
        /// LANDLOCK_ACCESS_FS_REMOVE_DIR
        const RemoveDir = 1 << 4;
        /// LANDLOCK_ACCESS_FS_REMOVE_FILE
        const RemoveFile = 1 << 5;
        /// LANDLOCK_ACCESS_FS_MAKE_CHAR
        const MakeChar = 1 << 6;
        /// LANDLOCK_ACCESS_FS_MAKE_DIR
        const MakeDir = 1 << 7;
        /// LANDLOCK_ACCESS_FS_MAKE_REG
        const MakeReg = 1 << 8;
        /// LANDLOCK_ACCESS_FS_MAKE_SOCK
        const MakeSock = 1 << 9;
        /// LANDLOCK_ACCESS_FS_MAKE_FIFO
        const MakeFifo = 1 << 10;
        /// LANDLOCK_ACCESS_FS_MAKE_BLOCK
        const MakeBlock = 1 << 11;
        /// LANDLOCK_ACCESS_FS_MAKE_SYM
        const MakeSym = 1 << 12;
        /// LANDLOCK_ACCESS_FS_REFER
        const Refer = 1 << 13;
        /// LANDLOCK_ACCESS_FS_TRUNCATE
        const Truncate = 1 << 14;
        /// LANDLOCK_ACCESS_FS_IOCTL_DEV
        const Ioctl = 1 << 15;
        /// LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        const Unix = 1 << 16;
    }
}
impl Filesystem {
    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_FS & self) != Self::None
    }
}

bitflags::bitflags! {
    /// Network Operations
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Network: u64 {
        const None = 0;
        /// LANDLOCK_ACCESS_NET_BIND_TCP
        const BindTCP = 1;
        /// LANDLOCK_ACCESS_NET_CONNECT_TCP
        const ConnectTCP = 2;
        /// LANDLOCK_ACCESS_NET_BIND_UDP
        const BindUDP = 4;
        /// LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
        const SendUDP = 8;
    }
}
impl Network {
    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_NET & self) != Self::None
    }
}

bitflags::bitflags! {
    /// Scoping Operations
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Scope: u64 {
        const None = 0;
        /// LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
        const NoSockets = 1;
        /// LANDLOCK_SCOPE_SIGNAL
        const NoSignals = 2;
    }
}
impl Scope {
    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_SCOPE & self) != Self::None
    }
}

bitflags::bitflags! {
    /// Permission Categories
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Permission: u64 {
        const None = 0;
        /// LANDLOCK_PERMISSION_NAMESPACE_USE
        const Namespace = 1;
        /// LANDLOCK_PERMISSION_CAPABILITY_USE
        const Capability = 2;
    }
}
impl Permission {
    /// Check if a given permission is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_PERMISSIONS & self) != Self::None
    }
}

bitflags::bitflags! {
    /// Namespace types that can be restricted via Landlock
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct NamespaceType: u64 {
        const None = 0;
        /// CLONE_NEWNS
        const Mount = 1 << 17;
        /// CLONE_NEWCGROUP
        const CGroup = 1 << 25;
        /// CLONE_NEWUTS
        const Uts = 1 << 26;
        /// CLONE_NEWIPC
        const Ipc = 1 << 27;
        /// CLONE_NEWUSER
        const User = 1 << 28;
        /// CLONE_NEWPID
        const Pid = 1 << 29;
        /// CLONE_NEWNET
        const Net = 1 << 30;
        /// CLONE_NEWTIME
        const Time = 1 << 7;
    }
}
impl NamespaceType {
    /// Check whether namespace restriction is supported on this kernel.
    #[must_use]
    pub fn supported(self) -> bool {
        Permission::Namespace.supported()
    }
}

bitflags::bitflags! {
    /// Linux capabilities that can be restricted via Landlock
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Capability: u64 {
        const None = 0;
        /// CAP_CHOWN
        const Chown = 1 << 0;
        /// CAP_DAC_OVERRIDE
        const DacOverride = 1 << 1;
        /// CAP_DAC_READ_SEARCH
        const DacReadSearch = 1 << 2;
        /// CAP_FOWNER
        const Fowner = 1 << 3;
        /// CAP_FSETID
        const Fsetid = 1 << 4;
        /// CAP_KILL
        const Kill = 1 << 5;
        /// CAP_SETGID
        const Setgid = 1 << 6;
        /// CAP_SETUID
        const Setuid = 1 << 7;
        /// CAP_SETPCAP
        const Setpcap = 1 << 8;
        /// CAP_LINUX_IMMUTABLE
        const LinuxImmutable = 1 << 9;
        /// CAP_NET_BIND_SERVICE
        const NetBindService = 1 << 10;
        /// CAP_NET_BROADCAST
        const NetBroadcast = 1 << 11;
        /// CAP_NET_ADMIN
        const NetAdmin = 1 << 12;
        /// CAP_NET_RAW
        const NetRaw = 1 << 13;
        /// CAP_IPC_LOCK
        const IpcLock = 1 << 14;
        /// CAP_IPC_OWNER
        const IpcOwner = 1 << 15;
        /// CAP_SYS_MODULE
        const SysModule = 1 << 16;
        /// CAP_SYS_RAWIO
        const SysRawio = 1 << 17;
        /// CAP_SYS_CHROOT
        const SysChroot = 1 << 18;
        /// CAP_SYS_PTRACE
        const SysPtrace = 1 << 19;
        /// CAP_SYS_PACCT
        const SysPacct = 1 << 20;
        /// CAP_SYS_ADMIN
        const SysAdmin = 1 << 21;
        /// CAP_SYS_BOOT
        const SysBoot = 1 << 22;
        /// CAP_SYS_NICE
        const SysNice = 1 << 23;
        /// CAP_SYS_RESOURCE
        const SysResource = 1 << 24;
        /// CAP_SYS_TIME
        const SysTime = 1 << 25;
        /// CAP_SYS_TTY_CONFIG
        const SysTtyConfig = 1 << 26;
        /// CAP_MKNOD
        const Mknod = 1 << 27;
        /// CAP_LEASE
        const Lease = 1 << 28;
        /// CAP_AUDIT_WRITE
        const AuditWrite = 1 << 29;
        /// CAP_AUDIT_CONTROL
        const AuditControl = 1 << 30;
        /// CAP_SETFCAP
        const Setfcap = 1 << 31;
        /// CAP_MAC_OVERRIDE
        const MacOverride = 1 << 32;
        /// CAP_MAC_ADMIN
        const MacAdmin = 1 << 33;
        /// CAP_SYSLOG
        const Syslog = 1 << 34;
        /// CAP_WAKE_ALARM
        const WakeAlarm = 1 << 35;
        /// CAP_BLOCK_SUSPEND
        const BlockSuspend = 1 << 36;
        /// CAP_AUDIT_READ
        const AuditRead = 1 << 37;
        /// CAP_PERFMON
        const Perfmon = 1 << 38;
        /// CAP_BPF
        const Bpf = 1 << 39;
        /// CAP_CHECKPOINT_RESTORE
        const CheckpointRestore = 1 << 40;
    }
}
impl Capability {
    /// Check whether capability restriction is supported on this kernel.
    #[must_use]
    pub fn supported(self) -> bool {
        Permission::Capability.supported()
    }
}

bitflags::bitflags! {
    /// Ruleset Flags
    #[derive(Clone, Copy, Hash, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
    pub struct Flag: u32 {
        const None = 0;
        /// LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
        const LogSameExecOff = 1 << 0;
        /// LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
        const LogSameExecOn = 1 << 1;
        /// LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
        const LogSubdomainsOff = 1 << 2;
        /// LANDLOCK_RESTRICT_SELF_TSYNC
        const TSync = 1 << 3;
        /// LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS
        const NoNewPrivs = 1 << 4;
    }
}
impl Flag {
    /// Check if a given property is supported on this kernel
    #[must_use]
    pub fn supported(self) -> bool {
        (*SUPPORTED_FLAGS & self) != Self::None
    }
}

/// A Landlock Ruleset.
#[allow(clippy::non_send_fields_in_send_ty)]
pub struct Ruleset {
    /// The attribute used to build the ruleset.
    attr: landlock_ruleset_attr,

    /// Flags to pass to the final restrict call
    flags: Flag,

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
                flags: Flag::None,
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
        if (*SUPPORTED_FS & attr) == Filesystem::None {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_access_fs |= attr.bits();
            }
            self.attr.handled_access_fs |= attr.bits();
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

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    fn new_net(&mut self, attr: Network, quiet: bool) -> Result<(), Error> {
        if (*SUPPORTED_NET & attr) == Network::None {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_access_net |= attr.bits();
            }
            self.attr.handled_access_net |= attr.bits();
            Ok(())
        }
    }

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handled_net(&mut self, attr: Network) -> Result<(), Error> {
        self.new_net(attr, false)
    }

    /// Add a Network Attribute to handle.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn handled_net_quiet(&mut self, attr: Network) -> Result<(), Error> {
        self.new_net(attr, true)
    }

    /// Add a Scoping rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the scope is unsupported
    fn new_scope(&mut self, scope: Scope, quiet: bool) -> Result<(), Error> {
        if (*SUPPORTED_SCOPE & scope) == Scope::None {
            Err(Error::Unsupported)
        } else {
            if quiet {
                self.attr.quiet_scoped |= scope.bits();
            }
            self.attr.scoped |= scope.bits();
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
        self.new_scope(attr, false)
    }

    /// Add a Scope rule for the Attribute.
    ///
    /// ## Errors
    ///
    /// If the attribute is unsupported
    #[inline]
    pub fn add_scope_quiet(&mut self, attr: Scope) -> Result<(), Error> {
        self.new_scope(attr, true)
    }

    /// Add a Permission category to handle
    ///
    /// ## Errors
    ///
    /// If the permission is unsupported.
    pub fn handled_permissions(&mut self, attr: Permission) -> Result<(), Error> {
        if (*SUPPORTED_PERMISSIONS & attr) == Permission::None {
            Err(Error::Unsupported)
        } else {
            self.attr.handled_permissions |= attr.bits();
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
        if (*SUPPORTED_FLAGS & flag) == Flag::None {
            Err(Error::Unsupported)
        } else {
            self.flags |= flag;
            Ok(())
        }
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
        if !flags.contains(Flag::NoNewPrivs)
            && unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        {
            return Err(Error::Errno(Errno::last()));
        }

        if unsafe { sys_landlock_restrict_self(fd, flags.bits()) } != 0 {
            Err(Error::Errno(Errno::last()))
        } else {
            Ok(())
        }
    }
}
unsafe impl Send for Ruleset {}
unsafe impl Sync for Ruleset {}
