# Landlock

This crate provides an interface to create and enforce [Landlock](https://docs.kernel.org/security/landlock.html) rulesets:

```rust
use landlock::{rule, ruleset::{Filesystem, Ruleset}};
use nix::errno::Errno;
use std::{fs, io, path};

let file = path::Path::new("/tmp").join("test.txt");
fs::write(&file, "hello").unwrap();

let mut ruleset = Ruleset::new().unwrap();
ruleset.handled_fs(Filesystem::ReadFile).unwrap();

// No rule grants READ_FILE.
ruleset.restrict().unwrap();
let result = fs::read_to_string(&file);
assert!(result.is_err());
assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
```

***

In contrast to the actual syscalls, this crate defers creation of the ruleset until the restrict call. This allows for rules and handled attributes to be set at the same time, and in whatever order is convenient. This leads to the only real significant deviation from using this crate to using the syscalls directly: You do not need to explicitly define handled attributes. The `fs`, `net` and `scope` member functions do update what kinds of attributes the ruleset will enforce, but because rules are created before the ruleset (And hence handled attributes) are created, this crate will automatically add any attribute for a given rule to the handled set.

For example:

```rust
use landlock::{rule, ruleset::{Filesystem, Ruleset}};
use nix::errno::Errno;
use std::{fs, io, path};

let file = path::Path::new("/tmp").join("test.txt");
fs::write(&file, "hello").unwrap();

let mut ruleset = Ruleset::new().unwrap();
let mut rule = rule::Path::new("/tmp").unwrap();
rule.allow(Filesystem::ReadFile).unwrap();
ruleset.add_rule(rule);
ruleset.restrict().unwrap();

assert_eq!(fs::read_to_string(&file).unwrap(), "hello");
```

We need only define a `ReadFile` rule, rather than having to update the `fs` handled field.

You can still use the handled functions to enforce a particular domain, even if no rules are defined for it, such as blocking *all* of a particular attribute.

## Rulesets

Landlock operates around a `ruleset`, which contains five pieces of information:
1. *Handled* Attributes are attributes that the Landlock policy should govern. If an Attribute is not in this list, all such operations are allowed; for example, if `Execute` is not in the `handled_fs` set, the program confined by the policy can execute programs anywhere in the filesystem. As mentioned above, you do not need to explicitly update these values, as attributes specified in rules are automatically added. You can modify this directly if you want to enforce a restriction without any rule providing an exception; for example, adding `Unix` to the handled set without any rule permitting access would disallow all communication over a Unix Socket. You can manage this set via:
	* `Ruleset::handled_fs` and `Ruleset::handled_fs_quiet` add a `Filesystem` attribute set.
	* `Ruleset::handled_net` and `Ruleset::handled_net_quiet` add a `Network` attribute set.
	* Attribute sets are combined with `|`, e.g. `Ruleset::handled_fs(Filesystem::ReadFile | Filesystem::ReadDir)`.

> [!note]
> `quiet` specifies that denials should not be logged by the Landlock logging system. Logging constitutes a negligable impact on performance, and can be very useful for tracking down `EACCES` errors.

2. Rules specify specific paths/ports, and the Attributes that should be permitted. `Ruleset` has two ways of adding rules
	1. `Ruleset::add_rule` and `Ruleset::add_rule_quiet` allow you to directly specify the rule. This takes a struct implementing the `Rule` trait, as the arguments for `Path` and `Net` rules differ.
	2. `Ruleset::multi_path` and `Ruleset::multi_port` accept a list of paths/ports, and a shared set of Attributes to apply over them. This also absolves the above trait, so it’s a little more concise.
3. Scopes allow for additional restrictions, particularly the ability to allow communicate to a non-landlocked process. Because this could be used to escape the sandbox, its restricted by default. You can use `add_scope` and `add_scope_quiet`.
4. Flags allow misc configuration of the policy, particularly the ability to configure logging sub-policies.
5. Permissions allow for restricting capabilities and namespaces.

>[!note]
> For ABI’s lower than 10, the `NoNewPrivileges` flag will not be present. However, Landlock mandates that the `prctl` is enforced. `restrict` automatically enables this feature regardless of ABI, so it is not necessary to use `prctl` or this flag while using this crate.

## Rules

There are four forms of Landlock rules:

### Path

A `PATH_BENEATH` rule defines the attributes allowed on a path, and all children contained within. These must be directories—you cannot define a path on a file (This crate *will* allow such a operation, though how Landlock will treat it is not entirely clear).

`rules::Path` implements the `Rule` trait,  meaning an instance can be consumed by `Ruleset::add_rule`. The specifics of the trait are for internal use, so the only important members are:

* `Path::new` takes a Path-like object and, if it can open it, returns a instance of the rule.

>[!note]
>This crate will *create* paths that do not exist. 

* `Path::new_with` folds creation with Attribute assignment, allowing you to pass a list of `Filesystem` Attributes.
* `Path::allow` and `Path::batch` allow you to assign Attributes to the rule.

### Net

A `NET` rule defines UDP/TCP networking, particularly how a specfic port should be permitted. The interface is identical to Path, but with Path-like objects replaced with `u64` ports.

### Namespace/Capabilities

A `Namespace` rule defines what namespaces the restricted program can create using `CLONE_*`. A `Capability` rule defines what capabilities the restricted program is allowed to use. Both require an ABI of 12 (Kernel 7.4)







