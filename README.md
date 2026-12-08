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

FUSE must be installed to build or run programs that use FUSE-Rust (i.e. kernel driver and libraries. Some platforms may also require userland utils like `fusermount`). A default installation of FUSE is usually sufficient.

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
mounts. Only the latest macFUSE release is supported, and fuser mounts with its
FSKit backend, which needs no kernel extension, and macOS 15.4 or later. macFUSE's file system
extensions must be enabled in System Settings > General > Login Items & Extensions > File System
Extensions. fuser's macOS CI tests this backend.

A filesystem behaves differently there than on Linux, mostly for what macOS and macFUSE do:

* Mount as the logged-in user: macOS enables file system extensions for each user, and a mount
  by root, as with `sudo`, may fail with "File system extension not found". A sandboxed process
  must be allowed to look up macFUSE's `io.macfuse.mount` service. See macFUSE's troubleshooting
  pages, for [users][macFUSE troubleshooting] and for
  [developers][macFUSE troubleshooting for developers].
* Do not `fork()` once the filesystem is mounted and carry on in the child, to run in the
  background for instance: the connection to macFUSE does not survive there.
* Unmounting is not lazy. `SessionUnmounter::unmount()` fails with `EBUSY` while the
  filesystem is in use, and leaves it mounted. Dropping the session, or
  `BackgroundSession::umount_and_join()`, unmounts it by force then, which fails whatever its
  users do from then on. A mount completes only once the session runs: unmounting before
  then, as `Session::unmount()` does, gives the mount up.
* Nothing unmounts the filesystem of a process that exits without unmounting, or is killed, as
  by Ctrl-C where the signal is not handled: it stays mounted, and fails whatever is asked of
  it, until it is unmounted, as with `umount <mountpoint>`. `MountOption::AutoUnmount` is
  ignored.
* Before macOS 27, FSKit does not tell the filesystem who made a request: `Request::uid()`,
  `gid()` and `pid()` are 0. On macOS 27, macFUSE 5.4.0 or later passes on the caller's user and
  group. So `SessionACL::RootAndOwner` keeps other users out on macOS 27 only, and lets every
  user through before it. `SessionACL::Owner`, the default, is not enforced by fuser with this
  backend: the volume is mounted without `allow_other`, and whether that keeps other users out
  is up to macFUSE.
* macFUSE speaks FUSE protocol 7.19, so a filesystem is sent none of the requests that later
  versions added. Its FSKit backend does not support the notification API yet, implements few of
  the mount options that its kernel extension does, and mounts read-only on macOS 26.4 or later
  only.

macFUSE's kernel extension is not supported, and fuser refuses a `backend=` mount option other
than `backend=fskit`.

[FUSE-T] is not supported: fuser is not tested with it, and does not speak its socket protocol.

Experimental: with the `experimental-macos-nfs` feature, fuser needs no macFUSE, on macOS 26 or
later. It serves the filesystem over NFSv4.1 from within the process, on a
Unix-domain socket that only the user running it can reach, and mounts it with macOS's own
`mount_nfs`; filesystems use the same API, and opens and byte-range locks reach them as with FUSE.
`MountOption::CUSTOM` values are passed to `mount_nfs`. NFS carries less than FUSE: requests
carry the caller's uid and gid but no supplementary groups, there are no extended attributes, and
notifications only invalidate what the client cached, within a second. The mount is soft: a
request that the filesystem takes more than some ten seconds to answer may fail with `ETIMEDOUT`.
Unmounting is as with macFUSE, but that `MountOption::AutoUnmount` has macOS unmount the
filesystem of a process that has gone, about a minute after it finds that nothing answers.
macOS's client cannot give a file the owner or group 0 while it maps ids through its
identity service: `chown` fails with "No space left on device".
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

Developed and tested on Linux. Tested under [Linux][FUSE for Linux] and [FreeBSD][FUSE for FreeBSD] using stable [Rust] (see CI for details).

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
