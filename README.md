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

Except for a single setup (mount) function call and a final teardown (umount) function call to libfuse, everything runs in Rust, and on Linux these calls to libfuse are optional. They can be removed by building without the "libfuse" feature flag. On macOS, libfuse is not used.

## Dependencies

FUSE must be installed to run programs that use FUSE-Rust, and except on macOS, to build them (i.e. kernel driver and libraries. Some platforms may also require userland utils like `fusermount`). A default installation of FUSE is usually sufficient.

To build FUSE-Rust or any program that depends on it, `pkg-config` needs to be installed as well, except on macOS.

### Linux

[FUSE for Linux] is available in most Linux distributions and usually called `fuse` or `fuse3` (this crate is compatible with both). To install on a Debian based system:

```sh
sudo apt-get install fuse3 libfuse3-dev
```

Install on CentOS:

```sh
sudo yum install fuse
```

To build, FUSE libraries and headers are required. The package is usually called `libfuse-dev` or `fuse-devel`. Also `pkg-config` is required for locating libraries and headers.

```sh
sudo apt-get install libfuse-dev pkg-config
```

```sh
sudo yum install fuse-devel pkgconfig
```

### macOS

Install [FUSE for macOS], which can be obtained from their website or installed using Homebrew.
Building does not need it, nor `pkg-config`: fuser loads macFUSE's MFMount framework when it
mounts. Only the latest macFUSE release is supported, on the latest macOS release: macFUSE
5.5.0 or later, on macOS 27 or later. fuser mounts with macFUSE's FSKit backend, which needs no
kernel extension. macFUSE's file system extensions must be enabled in System Settings > General >
Login Items & Extensions > File System Extensions. fuser's macOS CI tests this backend.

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
later. It serves the filesystem over NFSv4.1 from within the process, on a
Unix-domain socket that only the user running it can reach, and mounts it with macOS's own
`mount_nfs`; filesystems use the same API, and opens, byte-range locks and the removal of open
files reach them as with FUSE, except a file open only to users other than the one removing or
replacing it, as `SessionACL::All` and `RootAndOwner` allow, which macOS renames to a hidden
`.nfs.*` name and removes once it is closed. A filesystem is to give the id of a file removed while
open to no other node until every handle of the file is released, as FUSE's lookup counts have it,
and then to a regular file alone: macOS takes a node given that id for the removed file, so that a
file given it sooner loses what is written to it, and a directory fails with ESTALE.
As with FUSE, a file's writes, syncs, attribute changes, renames, links and removals reach the
filesystem one at a time, unless it asks for `InitFlags::FUSE_NODE_RWLOCK`, and a directory is
listed through one `opendir`, whose handle is released once the directory is removed. A listing is
read on through a new one, though, once the client has not read it for a minute, or once 64 other
listings read more recently are kept: `readdir` offsets should hold from one open to the next, and
may be asked for again.
`MountOption::CUSTOM` values are passed to `mount_nfs`. NFS carries less than FUSE: requests
carry the caller's uid and gid but no supplementary groups, there are no extended attributes, and
notifications only invalidate what the client cached, within a second. As with FUSE, a request
waits for the filesystem however long it takes, unless macOS drops the mount, as below, or a
termination signal interrupts the caller, which none does while it opens, closes or locks a file;
one that takes some seconds may have macOS report the server as not responding. Calls to the mount
of a process that has gone without unmounting wait likewise, until `umount -f`, or until macOS drops
the mount about five minutes after it is next used: a process killed while it has a file open there
cannot exit until then. `MountOption::AutoUnmount` is recommended: a shell that the process starts
then unmounts the mount by force within seconds as the process exits, so that it can. `umount`
gives the mount up to ten seconds to sync, and where a mount inside it holds up the listing of the
mount table that the shell reads first, that takes up to sixteen more. A filesystem mounted over it
is left alone, and the mount goes once that has, unless a hung mount elsewhere holds the listing up
meanwhile, or the filesystem is mounted after the shell has read the table, such as while `umount`
waits for the sync: it is then the filesystem on top that is unmounted. An exit that waits on the
mount itself, as with a thread of the process inside an open, close or lock there, or a file open
there above the shell's pipe, which is kept at a high descriptor, ends only when macOS drops the
mount, or with `umount -f`. Should the shell be killed first, the mount stays until then too, and a
child forked without exec keeps it until the child ends. With or without `MountOption::AutoUnmount`,
macOS drops the mount of a live process that answers nothing for five minutes too, as one stopped in
a debugger, or one whose filesystem holds up 16 requests while the client has 16 more waiting, as
one large copy can, which keeps the client from renewing its lease: requests waiting for one of
those 32 to be answered fail after about 200 seconds, and files lose their byte-range locks. It
drops a mount as `umount -f` would: calls to it fail, what applications wrote there but the client
had not yet sent to the filesystem is lost, though write(2) succeeded, and the mount goes, and the
session ends with it. With `MountOption::CUSTOM("deadtimeout=0")`, macOS never drops the mount: that
of a process that has gone stays until `umount -f`, or until the shell unmounts it, and an exit that
waits on it hangs until `umount -f`. macOS's
client cannot give a file the owner or group 0 while it maps ids through its identity service:
`chown` fails with "No space left on device".
`sudo sysctl vfs.generic.nfs.client.idmap_ctrl=0` has it map them itself. See `src/mnt/nfs/mod.rs`
for the details.


#### To install using Homebrew

```sh
brew install --cask macfuse
```

### FreeBSD

Install packages `fusefs-libs` and `pkgconf`.

```sh
pkg install fusefs-libs pkgconf
```

## Usage

```sh
cargo add fuser
```

or put this in your `Cargo.toml`:

```toml
[dependencies]
fuser = "0.15"
```

To create a new filesystem, implement the trait `fuser::Filesystem`. See the [documentation] for details or the `examples` directory for some basic examples.

## To Do

Most features of libfuse up to 3.10.3 are implemented. Feel free to contribute. See the [list of issues][issues] on GitHub and search the source files for comments containing "`TODO`" or "`FIXME`" to see what's still missing.

## Compatibility

Developed and tested on Linux. Tested under [Linux][FUSE for Linux], [FreeBSD][FUSE for FreeBSD] and [macOS][FUSE for macOS] (macFUSE's FSKit backend, and the experimental NFS backend) using stable [Rust] (see CI for details).

## License

Licensed under [MIT License](LICENSE.md), except for those files in `examples/` that explicitly contain a different license.

## Contribution

**Pull requests are no longer being accepted. Please file an issue, or fork the project instead.**

Fork, hack, ~~submit pull request~~. Make sure to make it useful for the target audience, keep the project's philosophy and Rust coding standards in mind. For larger or essential changes, you may want to open an issue for discussion first. Also remember to update the [Changelog] if your changes are relevant to the users.

[Rust]: https://rust-lang.org
[Homebrew]: https://brew.sh
[Changelog]: https://keepachangelog.com/en/1.0.0/

[FUSE-Rust]: https://github.com/cberner/fuser
[issues]: https://github.com/cberner/fuser/issues
[Documentation]: https://docs.rs/fuser

[FUSE for Linux]: https://github.com/libfuse/libfuse/
[FUSE for macOS]: https://macfuse.github.io
[macFUSE troubleshooting]: https://github.com/macfuse/macfuse/wiki/Troubleshooting
[macFUSE troubleshooting for developers]: https://github.com/macfuse/macfuse/wiki/Troubleshooting-(Developer)
[FUSE-T]: https://www.fuse-t.org
[FUSE for FreeBSD]: https://wiki.freebsd.org/FUSEFS
