//! Raw C interface
#![allow(
    non_camel_case_types,
    dead_code,
    clippy::missing_safety_doc,
    clippy::doc_markdown,
    clippy::too_long_first_doc_paragraph
)]

use nix::libc::{
    SYS_landlock_add_rule, SYS_landlock_create_ruleset, SYS_landlock_restrict_self, size_t, syscall,
};
use std::ffi::{c_int, c_long, c_void};

/// Ruleset definition.
#[repr(C)]
pub struct landlock_ruleset_attr {
    /// Bitmask of handled filesystem actions
    pub handled_access_fs: u64,

    /// Bitmask of handled network actions
    pub handled_access_net: u64,

    /// Bitmask of scopes restricting a Landlock domain from accessing outside resources (e.g. IPCs).
    pub scoped: u64,

    /// Bitmask of filesystem actions which should not be logged if per-object quiet flag is set.
    pub quiet_access_fs: u64,

    /// Bitmask of network actions which should not be logged if per-object quiet flag is set.
    pub quiet_access_net: u64,

    /// Bitmask of scoped actions which should not be logged.
    pub quiet_scoped: u64,

    /// Bitmask of handled permission categories.
    pub handled_permissions: u64,
}

/// Argument of sys_landlock_add_rule()
#[repr(C)]
pub enum landlock_rule_type {
    /// Type of a &struct landlock_path_beneath_attr
    LANDLOCK_RULE_PATH_BENEATH = 1,

    /// Type of a &struct landlock_net_port_attr
    LANDLOCK_RULE_NET_PORT,

    /// Type of a &struct landlock_namespace_attr
    LANDLOCK_RULE_NAMESPACE,

    /// Type of a &struct landlock_capability_attr
    LANDLOCK_RULE_CAPABILITY,
}

/// Path hierarchy definition
#[repr(C)]
pub struct landlock_path_beneath_attr {
    /// Bitmask of allowed actions for this file hierarchy
    pub allowed_access: u64,

    /// File descriptor, preferably opened with `O_PATH`, which identifies the parent directory of a file hierarchy
    pub parent_fd: i32,
}

/// Network port definition
#[repr(C)]
pub struct landlock_net_port_attr {
    /// Bitmask of allowed network actions for a port
    pub allowed_access: u64,

    /// Network port in host endianness.
    pub port: u64,
}

/// Namespace type definition
#[repr(C)]
pub struct landlock_namespace_attr {
    /// Permission category
    pub permissions: u64,

    /// Bitmask of allowed namespace types
    pub allowed_namespace_types: u64,

    /// Bitmask of quiet namespace types
    pub quiet_namespace_types: u64,
}

/// Capability definition
#[repr(C)]
pub struct landlock_capability_attr {
    /// Permission category
    pub permissions: u64,

    /// Bitmask of allowed capabilities
    pub allowed_capabilities: u64,

    /// Bitmask of quiet capabilities
    pub quiet_capabilities: u64,
}

/// Get the highest supported Landlock ABI version (starting at 1).
pub static LANDLOCK_CREATE_RULESET_VERSION: u32 = 1u32 << 0;

/// Get a bitmask of fixed issues for the current Landlock ABI version.
pub static LANDLOCK_CREATE_RULESET_ERRATA: u32 = 1u32 << 1;

/// Disables logging of denied accesses originating from the thread creating
/// the Landlock domain, as well as its children, as long as they continue
/// running the same executable code (i.e., without an intervening
/// :manpage:`execve(2)` call). This is intended for programs that execute
/// unknown code without invoking :manpage:`execve(2)`, such as script
/// interpreters. Programs that only sandbox themselves should not set this
/// flag, so users can be notified of unauthorized access attempts via system
/// logs.
pub static LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF: u32 = 1u32 << 0;

/// Enables logging of denied accesses after an :manpage:`execve(2)` call,
/// providing visibility into unauthorized access attempts by newly executed
/// programs within the created Landlock domain. This flag is recommended
/// only when all potential executables in the domain are expected to comply
/// with the access restrictions, as excessive audit log entries could make
/// it more difficult to identify critical events.
pub static LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON: u32 = 1u32 << 1;

/// Disables logging of denied accesses originating from nested Landlock
/// domains created by the caller or its descendants. This flag should be set
/// according to runtime configuration, not hardcoded, to avoid suppressing
/// important security events. It is useful for container runtimes or
/// sandboxing tools that may launch programs which themselves create
/// Landlock domains and could otherwise generate excessive logs. Unlike
/// ``LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF``, this flag only affects
/// future nested domains, not the one being created. It can also be used
/// with a @ruleset_fd value of -1 to mute subdomain logs without creating a
/// domain.  When combined with %LANDLOCK_RESTRICT_SELF_TSYNC and a
/// @ruleset_fd value of -1, this configuration is propagated to all threads
/// of the current process.
pub static LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF: u32 = 1u32 << 2;

/// Applies the new Landlock configuration atomically to all threads of the
/// current process, including the Landlock domain and logging
/// configuration. This overrides the Landlock configuration of sibling
/// threads, irrespective of previously established Landlock domains and
/// logging configurations on these threads.
///
/// If the calling thread is running with no_new_privs, this operation
/// enables no_new_privs on the sibling threads as well.
pub static LANDLOCK_RESTRICT_SELF_TSYNC: u32 = 1u32 << 3;

pub static LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS: u32 = 1u32 << 4;

/// Restrict the use of namespace type
pub static LANDLOCK_PERMISSION_NAMESPACE_USE: u64 = 1u64 << 0;

/// Restrict the use of Linux capabilities
pub static LANDLOCK_PERMISSION_CAPABILITY_USE: u64 = 1u64 << 1;

/// Execute a file.
pub static LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1u64 << 0;

/// Open a file with write access.
pub static LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1u64 << 1;

/// Open a file with read access.
pub static LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1u64 << 2;

/// Open a directory or list its content.
pub static LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1u64 << 3;

/// Remove an empty directory or rename one.
pub static LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1u64 << 4;

/// Unlink (or rename) a file.
pub static LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1u64 << 5;

/// Create (or rename or link) a character device.
pub static LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1u64 << 6;

/// Create (or rename) a directory.
pub static LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1u64 << 7;

/// Create (or rename or link) a regular file.
pub static LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1u64 << 8;

///  Create (or rename or link) a UNIX domain socket.
pub static LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1u64 << 9;

/// Create (or rename or link) a named pipe.
pub static LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1u64 << 10;

/// Create (or rename or link) a block device.
pub static LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1u64 << 11;

/// Create (or rename or link) a symbolic link.
pub static LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1u64 << 12;

/// Link or rename a file from or to a directory (i.e. reparent a file hierarchy).
pub static LANDLOCK_ACCESS_FS_REFER: u64 = 1u64 << 13;

/// Truncate a file
pub static LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1u64 << 14;

/// Invoke ioctl commands on an opened character or block device.
pub static LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1u64 << 15;

/// Look up pathname UNIX domain sockets
pub static LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1u64 << 16;

/// Bind TCP sockets to the given localport.
pub static LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1u64 << 0;

/// Connect TCP sockets to the given remote port.
pub static LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1u64 << 1;

/// Bind UDP sockets to the given local
pub static LANDLOCK_ACCESS_NET_BIND_UDP: u64 = 1u64 << 2;

/// Set the remote port of UDP sockets to the given port, or send datagrams
/// to the given remote port ignoring any destination pre-set on a socket.
pub static LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP: u64 = 1u64 << 3;

/// Restrict a sandboxed process from connecting to an abstract UNIX socket created by a process outside the
/// related Landlock domain (e.g., a parent domain or a non-sandboxed process).
pub static LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1u64 << 0;

/// Restrict a sandboxed process from sending a signal
/// to another process outside the domain.
pub static LANDLOCK_SCOPE_SIGNAL: u64 = 1u64 << 1;

/// Together with the quiet_* fields in struct landlock_ruleset_attr,
/// this flag controls whether Landlock will log audit messages when
/// access to the objects covered by this rule is denied by this layer.
pub static LANDLOCK_ADD_RULE_QUIET: u32 = 1u32 << 0;

/// Create a new ruleset
/// Parameters
/// const struct landlock_ruleset_attr __user *const attr
/// Pointer to a struct landlock_ruleset_attr identifying the scope of the new ruleset.
///
/// const size_t size
/// Size of the pointed struct landlock_ruleset_attr (needed for backward and forward compatibility).
///
/// const __u32 flags
/// Supported values:
///
/// Description
///
/// LANDLOCK_CREATE_RULESET_VERSION
///
/// LANDLOCK_CREATE_RULESET_ERRATA
///
/// This system call enables to create a new Landlock ruleset.
///
/// If LANDLOCK_CREATE_RULESET_VERSION or LANDLOCK_CREATE_RULESET_ERRATA is set, then attr must be NULL and size must be 0.
///
/// EOPNOTSUPP: Landlock is supported by the kernel but disabled at boot time;
///
/// EINVAL: unknown flags, or unknown access, or unknown scope, or too small size;
///
/// EINVAL: quiet_access_fs, quiet_access_net, or quiet_scoped is not a subset of the corresponding handled_access_fs, handled_access_net, or scoped;
///
/// E2BIG: attr or size inconsistencies;
///
/// EFAULT: attr or size inconsistencies;
///
/// ENOMSG: empty landlock_ruleset_attr.handled_access_fs.
///
/// Flags
///
/// LANDLOCK_CREATE_RULESET_VERSION
/// Get the highest supported Landlock ABI version (starting at 1).
///
/// LANDLOCK_CREATE_RULESET_ERRATA
/// Get a bitmask of fixed issues for the current Landlock ABI version.
///
/// Return
///
/// The ruleset file descriptor on success, the Landlock ABI version if LANDLOCK_CREATE_RULESET_VERSION is set, the errata value if LANDLOCK_CREATE_RULESET_ERRATA is set, or -errno on failure. Possible returned errors are:
#[must_use]
pub unsafe fn sys_landlock_create_ruleset(
    attr: *const landlock_ruleset_attr,
    size: size_t,
    flags: u32,
) -> c_long {
    unsafe { syscall(SYS_landlock_create_ruleset, attr, size, flags) }
}

/// Add a new rule to a ruleset
///
/// Parameters
///
/// const int ruleset_fd
/// File descriptor tied to the ruleset that should be extended with the new rule.
///
/// const enum landlock_rule_type rule_type
/// Identify the structure type pointed to by rule_attr: LANDLOCK_RULE_PATH_BENEATH or LANDLOCK_RULE_NET_PORT.
///
/// const void __user *const rule_attr
/// Pointer to a rule (matching the rule_type).
///
/// const __u32 flags
/// Must be 0 or LANDLOCK_ADD_RULE_QUIET.
///
/// Description
///
/// This system call enables to define a new rule and add it to an existing ruleset.
///
/// EOPNOTSUPP: Landlock is supported by the kernel but disabled at boot time;
///
/// EAFNOSUPPORT: rule_type is LANDLOCK_RULE_NET_PORT but TCP/IP is not supported by the running kernel;
///
/// EINVAL: flags is not valid;
///
/// EINVAL: The rule accesses are inconsistent (i.e. landlock_path_beneath_attr.allowed_access or landlock_net_port_attr.allowed_access is not a subset of the ruleset handled accesses)
///
/// EINVAL: landlock_net_port_attr.port is greater than 65535;
///
/// EINVAL: LANDLOCK_ADD_RULE_QUIET is passed but the ruleset has no quiet access bits set for the corresponding rule type.
///
/// ENOMSG: Empty accesses (e.g. landlock_path_beneath_attr.allowed_access is 0) and no flags;
///
/// EBADF: ruleset_fd is not a file descriptor for the current thread, or a member of rule_attr is not a file descriptor as expected;
///
/// EBADFD: ruleset_fd is not a ruleset file descriptor, or a member of rule_attr is not the expected file descriptor type;
///
/// EPERM: ruleset_fd has no write access to the underlying ruleset;
///
/// EFAULT: rule_attr was not a valid address.
///
/// Flags
///
/// LANDLOCK_ADD_RULE_QUIET
/// Together with the quiet_* fields in struct landlock_ruleset_attr, this flag controls whether Landlock will log audit messages when access to the objects covered by this rule is denied by this layer.
///
/// If logging is enabled, when Landlock denies an access, it will suppress the log if all of the following are true:
///
/// this layer is the innermost layer that denied the access;
///
/// all accesses denied by this layer are part of the quiet_* fields in the related struct landlock_ruleset_attr;
///
/// the object (or one of its parents, for filesystem rules) is marked as “quiet” via LANDLOCK_ADD_RULE_QUIET.
///
/// Because logging is only suppressed by a layer if the layer denies access, a sandboxed program cannot use this flag to “hide” access denials, without denying itself the access in the first place.
///
/// The effect of this flag does not depend on the value of allowed_access in the passed in rule_attr. When this flag is present, the caller is also allowed to pass in an empty allowed_access.
///
/// Return
///
/// 0 on success, or -errno on failure. Possible returned errors are:
#[must_use]
pub unsafe fn sys_landlock_add_rule(
    ruleset_fd: c_int,
    rule_type: landlock_rule_type,
    rule_attr: *const c_void,
    flags: u32,
) -> c_long {
    unsafe {
        syscall(
            SYS_landlock_add_rule,
            ruleset_fd,
            rule_type,
            rule_attr,
            flags,
        )
    }
}

/// Enforce a ruleset on the calling thread
///
/// Parameters
///
/// const int ruleset_fd
/// File descriptor tied to the ruleset to merge with the target.
///
/// const __u32 flags
/// Supported values:
///
/// Description
///
/// LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
///
/// LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
///
/// LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
///
/// LANDLOCK_RESTRICT_SELF_TSYNC
///
/// LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS
///
/// This system call enforces a Landlock ruleset on the current thread. Enforcing a ruleset requires that the task has CAP_SYS_ADMIN in its namespace or is running with no_new_privs. This avoids scenarios where unprivileged tasks can affect the behavior of privileged children.
///
/// With LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS, the no_new_privs attribute of the calling thread is set only once the enforcement of the ruleset succeeded, which fulfills the above requirement: no_new_privs is set if and only if the call succeeds.
///
/// EOPNOTSUPP: Landlock is supported by the kernel but disabled at boot time;
///
/// EINVAL: flags contains an unknown bit.
///
/// EBADF: ruleset_fd is not a file descriptor for the current thread;
///
/// EBADFD: ruleset_fd is not a ruleset file descriptor;
///
/// EPERM: ruleset_fd has no read access to the underlying ruleset, or LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS is not set while the current thread is not running with no_new_privs and doesn’t have CAP_SYS_ADMIN in its namespace.
///
/// E2BIG: The maximum number of stacked rulesets is reached for the current thread.
///
/// Flags
///
/// By default, denied accesses originating from programs that sandbox themselves are logged via the audit subsystem. Such events typically indicate unexpected behavior, such as bugs or exploitation attempts. However, to avoid excessive logging, access requests denied by a domain not created by the originating program are not logged by default. The rationale is that programs should know their own behavior, but not necessarily the behavior of other programs. This default configuration is suitable for most programs that sandbox themselves. For specific use cases, the following flags allow programs to modify this default logging behavior.
///
/// The LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF and LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON flags apply to the newly created Landlock domain.
///
/// LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
/// Disables logging of denied accesses originating from the thread creating the Landlock domain, as well as its children, as long as they continue running the same executable code (i.e., without an intervening execve(2) call). This is intended for programs that execute unknown code without invoking execve(2), such as script interpreters. Programs that only sandbox themselves should not set this flag, so users can be notified of unauthorized access attempts via system logs.
///
/// LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
/// Enables logging of denied accesses after an execve(2) call, providing visibility into unauthorized access attempts by newly executed programs within the created Landlock domain. This flag is recommended only when all potential executables in the domain are expected to comply with the access restrictions, as excessive audit log entries could make it more difficult to identify critical events.
///
/// LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
/// Disables logging of denied accesses originating from nested Landlock domains created by the caller or its descendants. This flag should be set according to runtime configuration, not hardcoded, to avoid suppressing important security events. It is useful for container runtimes or sandboxing tools that may launch programs which themselves create Landlock domains and could otherwise generate excessive logs. Unlike LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF, this flag only affects future nested domains, not the one being created. It can also be used with a ruleset_fd value of -1 to mute subdomain logs without creating a domain. When combined with LANDLOCK_RESTRICT_SELF_TSYNC and a ruleset_fd value of -1, this configuration is propagated to all threads of the current process.
///
/// The following flag supports policy enforcement in multithreaded processes:
///
/// LANDLOCK_RESTRICT_SELF_TSYNC
/// Applies the new Landlock configuration atomically to all threads of the current process, including the Landlock domain and logging configuration. This overrides the Landlock configuration of sibling threads, irrespective of previously established Landlock domains and logging configurations on these threads.
///
/// If the calling thread is running with no_new_privs, this operation enables no_new_privs on the sibling threads as well.
///
/// The following flag ties the no_new_privs attribute to the ruleset enforcement:
///
/// LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS
/// Sets the no_new_privs attribute of the calling thread only once the enforcement of the ruleset succeeded: no_new_privs is set if and only if sys_landlock_restrict_self() succeeds. This removes the need for a prior prctl(2) PR_SET_NO_NEW_PRIVS call (or CAP_SYS_ADMIN use). This flag requires a ruleset. When combined with LANDLOCK_RESTRICT_SELF_TSYNC, no_new_privs is set on the sibling threads as well.
///
/// Return
///
/// 0 on success, or -errno on failure. Possible returned errors are:
#[must_use]
pub unsafe fn sys_landlock_restrict_self(ruleset_fd: c_int, flags: u32) -> c_long {
    unsafe { syscall(SYS_landlock_restrict_self, ruleset_fd, flags) }
}
