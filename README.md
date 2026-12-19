# FUSE (Filesystem in Userspace) for Rust

![CI](https://github.com/cberner/fuser/actions/workflows/ci.yml/badge.svg)
[![Crates.io](https://img.shields.io/crates/v/fuser.svg)](https://crates.io/crates/fuser)
[![Documentation](https://docs.rs/fuser/badge.svg)](https://docs.rs/fuser)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/cberner/fuser/blob/master/LICENSE.md)
[![dependency status](https://deps.rs/repo/github/cberner/fuser/status.svg)](https://deps.rs/repo/github/cberner/fuser)

## About

**FUSE-Rust** is a [Rust] library crate for easy implementation of [FUSE filesystems][FUSE for Linux] in userspace.

FUSE-Rust does not just provide bindings, it is a rewrite of the original FUSE C library to fully take advantage of Rust's architecture.

This library was originally forked from the [`fuse` crate](https://github.com/zargony/fuse-rs) with the intention
of continuing development. In particular adding features from ABIs after 7.19

## Use of AI

Version 0.18.0 is the last version that was primarily developed without coding agents.

Future releases will be developed primarily by a coding agent, as I believe this will lead to higher quality code,
and faster feature development.
All the changes will receive at least a cursory review from a human, and a full review from a coding agent.

## Documentation

[FUSE-Rust reference][Documentation]

## Details

A working FUSE filesystem consists of three parts:

1. The **kernel driver** that registers as a filesystem and forwards operations into a communication channel to a userspace process that handles them.
1. The **userspace library** (libfuse) that helps the userspace process to establish and run communication with the kernel driver.
1. The **userspace implementation** that actually processes the filesystem operations.

The kernel driver is provided by the FUSE project, the userspace implementation needs to be provided by the developer. FUSE-Rust provides a replacement for the libfuse userspace library between these two. This way, a developer can fully take advantage of the Rust type interface and runtime features when building a FUSE filesystem in Rust.

Everything runs in Rust, mounting and unmounting included: FUSE-Rust does not link libfuse, on any platform.

## Dependencies

FUSE must be installed to run programs that use FUSE-Rust: the kernel driver and, on Linux, the `fusermount3` mount helper. Nothing but Rust is needed to build them.

### Linux

[FUSE for Linux] is available in most Linux distributions and usually called `fuse3`. FUSE-Rust mounts with `mount(2)` where the process is allowed to, as root is, and otherwise through `fusermount3`, or the `fusermount` of the older `fuse` package. `MountOption::AutoUnmount` always needs the helper. To install on a Debian based system:

```sh
sudo apt-get install fuse3
```

Install on Fedora or RHEL:

```sh
sudo dnf install fuse3
```

### macOS

Install [FUSE for macOS], which can be obtained from their website or installed using Homebrew.
Building does not need it: fuser loads macFUSE's MFMount framework when it mounts. Only the latest
macFUSE release is supported, on the latest macOS release: macFUSE 5.5.0 or later, on macOS 27 or
later. fuser mounts with macFUSE's FSKit backend, which needs no kernel extension. macFUSE's file
system extensions must be enabled in System Settings > General > Login Items & Extensions > File
System Extensions. fuser's macOS CI tests this backend.

What differs from Linux:

* Mount as the logged-in user: a mount by root, as with `sudo`, may fail. See macFUSE's
  troubleshooting pages for [users][macFUSE troubleshooting] and
  [developers][macFUSE troubleshooting for developers].
* Do not `fork()` after mounting: the connection to macFUSE does not survive in the child.
* Unmounting is not lazy: `SessionUnmounter::unmount()` fails with `EBUSY` while the filesystem
  is in use.
* A process that exits without unmounting leaves its filesystem mounted, until
  `umount <mountpoint>`. `MountOption::AutoUnmount` is ignored.
* `SessionACL::Owner`, the default, is enforced by fuser rather than the kernel, as
  `SessionACL::RootAndOwner` is: macFUSE's FSKit backend has no `allow_other`. It also allows
  root, as macFUSE's own requests read as root's, and cannot refuse what macFUSE answers from its
  caches, or through a handle that another process opened. To keep other users out, mount under a
  directory that they cannot enter.
* `chown` succeeds without reaching the filesystem, as macFUSE mounts with `noowners`.
* macFUSE speaks FUSE protocol 7.19, and its FSKit backend does not support the notification
  API yet.

macFUSE's kernel extension is not supported, and fuser refuses a `backend=` mount option other
than `backend=fskit`.

[FUSE-T] is not supported: fuser is not tested with it, and does not speak its socket protocol.

Experimental: with the `experimental-macos-nfs` feature, fuser needs no macFUSE, on macOS 27 or
later. It serves the filesystem over NFSv4.1 from within the process, on a Unix-domain socket that
only the user running it can reach, and mounts it with macOS's own `mount_nfs`. Filesystems use the
same API, and opens, byte-range locks and the removal of open files reach them as with FUSE, except
a file open only to users other than the one removing it, which macOS renames to a hidden `.nfs.*`
name first. But the kernel's client is an NFS client:

* NFS carries less than FUSE: requests carry the caller's uid and gid but no supplementary groups,
  there are no extended attributes, and notifications only invalidate what the client cached, within
  a second.
* A filesystem is to give the id of a file removed while open to no other node until every handle of
  the file is released, and then to a regular file alone. Its `readdir` offsets should hold from one
  open of a directory to the next.
* macOS drops a mount that answers nothing for five minutes, as `umount -f` would, so that writes
  not yet sent to the filesystem are lost: that of a process that has gone without unmounting, once
  the mount is next used, of one stopped in a debugger, or of one whose filesystem holds up 16
  requests while the client has 16 more waiting. `MountOption::CUSTOM("deadtimeout=0")` has macOS
  keep the mount. `MountOption::AutoUnmount` is recommended, which unmounts the mount as its process
  exits.

[docs/macos-nfs.md](docs/macos-nfs.md) has all of it: what reaches the filesystem and in what
order, what the client caches, how signals and interrupts work, and what `MountOption::AutoUnmount`
can and cannot do.


#### To install using Homebrew

```sh
brew install --cask macfuse
```

### FreeBSD

Nothing needs to be installed: the `fusefs` kernel module and `mount_fusefs` are part of the base system. Load the module before mounting:

```sh
kldload fusefs
```

## Usage

```sh
cargo add fuser
```

or put this in your `Cargo.toml`:

```toml
[dependencies]
fuser = "0.21"
```

To create a new filesystem, implement the trait `fuser::Filesystem`. See the [documentation] for details or the [examples] directory for some basic examples.

A filesystem can also be written with `async fn`: implement the trait `fuser::asynchronous::AsyncFilesystem`, and mount it through `fuser::asynchronous::AsyncAdapter`. `AsyncAdapter::on_session_threads()` handles each request on the session thread that read it. With the `tokio` feature, `AsyncAdapter::with_own_runtime()` and `with_runtime()` run the filesystem on a [tokio] runtime instead. Without the feature, fuser does not depend on tokio. [`examples/async_hello.rs`][async_hello] is a basic example of it.

## To Do

On Linux, fuser speaks FUSE protocol 7.47, and implements all of it apart from FUSE over io_uring, passthrough with backing files registered by `FUSE_DEV_IOC_BACKING_CREATE`, and what only virtiofs uses, such as DAX and submounts. See the [list of issues][issues] on GitHub for what is still missing.

## Compatibility

Developed and tested on Linux. Tested under [Linux][FUSE for Linux], [FreeBSD][FUSE for FreeBSD] and [macOS][FUSE for macOS] (macFUSE's FSKit backend, and the experimental NFS backend) using stable [Rust] (see CI for details).

## License

Licensed under [MIT License](LICENSE.md), except for those files in `examples/` that explicitly contain a different license.

## Contribution

**Pull requests are no longer being accepted. Please file an issue, or fork the project instead.**

Fork, hack, ~~submit pull request~~. Make sure to make it useful for the target audience, keep the project's philosophy and Rust coding standards in mind. For larger or essential changes, you may want to open an issue for discussion first. Also remember to update the [Changelog] if your changes are relevant to the users.

[Rust]: https://rust-lang.org
[tokio]: https://tokio.rs
[Homebrew]: https://brew.sh
[Changelog]: CHANGELOG.md

[FUSE-Rust]: https://github.com/cberner/fuser
[issues]: https://github.com/cberner/fuser/issues
[Documentation]: https://docs.rs/fuser
[examples]: https://github.com/cberner/fuser/tree/master/examples
[async_hello]: https://github.com/cberner/fuser/blob/master/examples/async_hello.rs

[FUSE for Linux]: https://github.com/libfuse/libfuse/
[FUSE for macOS]: https://macfuse.github.io
[macFUSE troubleshooting]: https://github.com/macfuse/macfuse/wiki/Troubleshooting
[macFUSE troubleshooting for developers]: https://github.com/macfuse/macfuse/wiki/Troubleshooting-(Developer)
[FUSE-T]: https://www.fuse-t.org
[FUSE for FreeBSD]: https://wiki.freebsd.org/FUSEFS
