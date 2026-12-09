# FUSE for Rust - Changelog

## Unreleased

Breaking changes:
* `Filesystem::destroy()` takes `&self` and runs before `FUSE_DESTROY` is answered, as in libfuse.
  On a `fuseblk` mount, `umount` and the release of the block device now wait for it, where they
  previously completed first. Elsewhere it still runs when the session ends. It waits for requests
  being handled to return, and requests that arrive after it are answered with `EIO` instead of
  being dispatched. Cleanup that needs `&mut self` belongs in `Drop`
* macOS: filesystems are no longer advertised as case-insensitive by default. One that is
  requests `InitFlags::FUSE_CASE_INSENSITIVE` with `KernelConfig::add_capabilities()`
* macOS: `InitFlags` only defines the flags macFUSE has. Linux's flags from bit 7 up are gone
  there: bits 23 to 31 mean something else to macFUSE, so requesting `FUSE_NO_OPENDIR_SUPPORT`,
  for example, enabled `FUSE_NODE_RWLOCK` and stopped the kernel serializing operations on a
  node. `FUSE_ACCESS_EXTENDED` and `FUSE_NODE_RWLOCK` are added. `FUSE_MAX_PAGES` (macFUSE's
  `FUSE_PAYLOAD_BUF`) and `FUSE_INIT_EXT` (macFUSE's `FUSE_VOL_RENAME`) are no longer requested
  on macOS, and `KernelConfig::set_request_timeout()` is Linux-only
* macOS: macFUSE's kernel extension is no longer supported, and fuser always mounts with
  macFUSE's FSKit backend. A `backend=` mount option other than `backend=fskit` is refused.
  fuser could not mount the kernel extension with macFUSE 5.3 and later anyway (#752). libfuse
  is no longer linked on macOS, so building needs neither macFUSE nor `pkg-config`
* Remove the `macos-no-mount` feature. It let macOS code be checked on other platforms without
  macFUSE's libfuse, which macOS builds no longer link: check with `--target` alone
* macOS: remove `Filesystem::getxtimes()`, `Filesystem::exchange()` and `ReplyXTimes`, and stop
  requesting `InitFlags::FUSE_XTIMES`. macFUSE's FSKit backend never sends either request: it
  does not offer `FUSE_XTIMES`, and refuses `exchangedata(2)` itself. Creation times come with
  `getattr()`

New features:
* Experimental, macOS only: the `experimental-macos-nfs` feature mounts without macFUSE, through
  macOS's own NFSv4.1 client (macOS 27 or later). fuser serves NFSv4.1 from within the
  process, on a Unix-domain socket that only the user running the filesystem can reach, and
  translates each call into FUSE requests for the unchanged session, so `mount()`, `spawn_mount()`
  and `Session` work as before. The NFS server is fuser's own, with no dependencies. Requests carry
  the caller's uid and gid, and opens and byte-range locks reach the filesystem; supplementary
  groups and extended attributes are not supported, and notifications only invalidate what the
  client cached, within a second. As with FUSE, calls wait for the filesystem however long it takes,
  unless a termination signal interrupts them; a call the client gives up on asks no more of the
  filesystem, the request it waits for is interrupted, and a file it opened is closed again. Calls
  to the mount of a process that has gone wait too, until `umount -f`, or until macOS unmounts it
  about a minute after it is next used with `MountOption::AutoUnmount`. The client's lease is
  renewed even while the filesystem holds every request, so a busy filesystem is not taken for a
  dead server. Linux still uses FUSE
* Add `Filesystem::interrupt()`, called with `FUSE_INTERRUPT` when the process waiting on a
  request was signalled. The default answers `ENOSYS`, after which the kernel sends no more
* Add `ReplyCreate::created_with_ttls()` and `ReplyDirectoryPlus::add_with_ttls()` to reply with
  distinct entry and attribute TTLs, as `ReplyEntry::entry_with_ttls()` does
* Add `ReplyData::data_vectored()` to reply with data from several buffers without first copying
  them into one
* Add `KernelConfig::set_request_timeout()`, which has the kernel abort the connection when a
  request goes unanswered for too long (`FUSE_REQUEST_TIMEOUT`, Linux 6.14)
* Add `Filesystem::flock()` for BSD `flock(2)` locks, sent once `InitFlags::FUSE_FLOCK_LOCKS` is
  negotiated. They previously reached `setlk()` indistinguishable from POSIX locks, which the
  default implementation still forwards them to
* macOS: mount with macFUSE's FSKit backend, which needs no kernel extension. Only the latest
  macFUSE release is supported, on the latest macOS release: macOS 27 or later
* macOS: allow more than one event loop thread with `Config::n_threads`, which was refused
  outside Linux. `Config::clone_fd` is still Linux-only

Bug fixes:
* macOS: with macFUSE's FSKit backend, `spawn_mount()` and `Session::spawn()` return once the
  filesystem is reachable at the mount point, and fail if the mount does. They returned once
  the first request arrived, while the mount point could still show the directory beneath it,
  and a mount that failed later was only logged. Dropping a session whose mount had not yet
  completed hung, as nothing ended the connection: it is now closed
* macOS: `mount()` and `Session::run()` return the error of a mount that fails once the
  session runs, as `spawn_mount()` does. They returned `Ok(())` as if the filesystem had been
  unmounted. A mount that fails before then reports why, where it could report only that the
  connection had ended, and a failure that macFUSE gives no reason for no longer reads as
  "Resource temporarily unavailable"
* `SessionUnmounter::unmount()` and `Session::unmount()` can be tried again after they fail, as
  they do with `EBUSY` on macOS and the BSDs for a filesystem in use. The failed attempt gave
  up the mount: another returned `Ok(())` without unmounting, and neither did the session
  once it ended
* macOS: a mount point is resolved to its absolute path, without symbolic links, before
  macFUSE is asked to mount on it. A relative one was passed on as it was, to a service of
  macFUSE's that has another working directory, and the filesystem was later unmounted by
  whatever that path named in the directory the process was in by then
* macOS: a session only unmounts the filesystem that it mounted. The mount point was
  unmounted by its path, whatever was mounted there by then: another filesystem, if the
  session's own had been unmounted by someone else and its `BackgroundSession` was dropped
  later, or the one that the mount point was in, if the mount had not completed
* macOS: a filesystem that cannot be unmounted in order, as one that is still in use, is
  unmounted by force when its session is dropped, by `BackgroundSession::umount_and_join()`,
  and when a session that has ended is torn down, as after a panic in a `Filesystem` method.
  These gave up with the error, which left the filesystem mounted with nothing to serve it
  once the process had exited. Whatever is using it fails from then on. Force is only used on
  a filesystem that the mount table shows to be the session's own, and not on one of the
  session's own threads. `SessionUnmounter::unmount()` and `Session::unmount()` still leave a
  filesystem in use mounted, and served
* macOS: the connection to macFUSE is closed as soon as the session's event loop has ended, also
  while its `BackgroundSession` is still held, as after a panic in a `Filesystem` method.
  macFUSE then knows that nothing serves the volume, where requests waited for a session that
  had gone
* Fix a read of uninitialized memory when mounting through `fusermount`, reported by
  MemorySanitizer
* Fix "Failed to send FUSE reply" errors logged for interrupted requests with `clone_fd`
* Fix the kernel sending `FUSE_INTERRUPT` for every interrupted request on a session not
  owned by root
* Raise the minimum versions of dependencies to ones fuser is tested with. Some could not be
  resolved together, such as `libc` 0.2.51 with `nix`
* Fix building for Android without the `libfuse` feature, which now uses the pure-Rust backend
* Say that `MountOption::AutoUnmount` is what needs a FUSE mount helper when none is found
* Document that `Session::from_fd()` is not supported on macOS, and that `Session::as_fd()`
  returns a placeholder there, as macOS has no FUSE device
* macOS: allow `MountOption::AutoUnmount` with `SessionACL::Owner`, which was refused for want
  of a `fusermount3` macOS does not have. It has no effect with macFUSE's FSKit backend, which
  leaves the mount in place once the process has gone, and is documented and logged as such
* Document that `SessionACL::RootAndOwner` is enforced in userspace, so anything the kernel has
  cached is visible to every user, as is all file data once `open()` replies `ENOSYS`. Use
  `MountOption::DefaultPermissions` to have the kernel check every access
* Fix building for NetBSD, DragonFly and OpenBSD. On OpenBSD, `Errno::ENOLINK` and
  `Errno::EMULTIHOP` are not defined, since it has no such errors
* Fix a request hanging forever on NetBSD when its reply did not yet fit in perfused's socket
  buffer. The reply is now retried instead of dropped
* Allow `MountOption::AutoUnmount` with `SessionACL::Owner` when running as root, or with
  fusermount3 3.15 or later. It is still refused with older helpers for other users, since they
  leave the mount in place
* macOS: the INIT reply is sized for the protocol version both sides speak, rather than the
  peer's alone, and RENAME is parsed with macFUSE's extended layout only when `FUSE_RENAME_SWAP`
  was negotiated, as macFUSE's libfuse does
* macOS: `SessionACL::Owner` and `SessionACL::RootAndOwner` keep other users out with macFUSE's
  FSKit backend, which says who makes a request on macOS 27 or later. `SessionACL::Owner`
  allows root's requests there too, as those that macFUSE makes itself read as root's. Before
  macOS 27, where every request does, mounting with either fails: only `SessionACL::All` can
  be mounted there
* macOS: `MountOption::AutoUnmount`, `MountOption::Subtype` and `MountOption::DirSync` are not
  passed to macFUSE, which has no such options
* macOS: fix a panic of the session thread on a `setattr` whose `crtime`, `chgtime` or
  `bkuptime` is before 1970. Only the one such `crtime` that macOS itself sends was handled
* Document that FUSE-T is not supported on macOS
* Document that only the latest macFUSE release is supported, on the latest macOS release

## 0.19.0 - 2026-11-20

Breaking changes:
* `Request::uid()` and `Request::gid()` return `Option<u32>`, since an idmapped mount has no caller
  ids. `experimental::RequestContext::user_id()` and `group_id()` likewise return `Option<u32>`
* Add an `Owner` argument to `mknod()`, `mkdir()`, `symlink()`, `create()` and `tmpfile()`, and an
  `Option<Owner>` argument to `rename()`
* Add a `kill_suid_gid` argument to `setattr()`, `open()` and `create()`, for
  `FUSE_HANDLE_KILLPRIV_V2`
* `KernelConfig::add_capabilities()` refuses capabilities fuser cannot honor, such as
  `FUSE_SECURITY_CTX` and `FUSE_OVER_IO_URING`
* `KernelConfig::set_max_write()` rejects values below 4096
* `Session::new()` rejects `MountOption::Subtype` and `MountOption::CUSTOM` values containing a
  comma or backslash, and any mount option value containing a NUL
* Dropping a `BackgroundSession` now waits for the session to end, so that `Filesystem::destroy()`
  has run. The `guard` field is now private
* Unmount lazily as root on Linux, instead of failing with `EBUSY`.
  `BackgroundSession::umount_and_join()` returns `EBUSY` if the filesystem is still in use
* macOS: forward the `renamex_np(2)` flags to `rename()`. Filesystems must reply `EINVAL` to flags
  they do not support
* Remove the `macfuse-4-compat` feature flag

New features:
* Support idmapped mounts via `InitFlags::FUSE_ALLOW_IDMAP`, which requires `allow_other` and
  `default_permissions`
* Support `InitFlags::FUSE_HANDLE_KILLPRIV_V2`
* Support `InitFlags::FUSE_SETXATTR_EXT`
* Add `Filesystem::statx()` (ABI 7.39)
* Add `Filesystem::tmpfile()` for `O_TMPFILE`
* Add `Filesystem::syncfs()`
* Add `Notifier::inc_epoch()` to invalidate every cached directory entry at once
* Add `Notifier::expire_entry()`
* Add `remaining_capacity()` to `ReplyDirectory`, `ReplyDirectoryPlus` and the experimental
  `DirEntListBuilder`
* Add `TryFrom<&std::fs::Metadata>` for `FileAttr`
* Report ABI 7.44 to the kernel on non-macOS platforms, up from 7.40

Bug fixes:
* Fix unmounting with `MountOption::AutoUnmount` from within the mounting process
* Fix `Session::run()` returning an error after the connection was aborted with
  `FUSE_ABORT_ERROR`
* Fix meaningless errors, such as `Success (os error 0)`, when mounting fails inside libfuse
* Log which path could not be reached when a mount fails
* Fix teardown unmounting again after an external unmount, which could unmount an unrelated
  filesystem mounted at the same path
* Fix `MountOption::FSName` values containing a comma being parsed as further mount options
* Report `fusermount` unmount failures from the pure-rust and `libfuse2` backends
* Fix a per-mount memory leak in the `libfuse3` backend
* Fix corruption of pre-1970 timestamps with fractional seconds in `setattr()`
* macOS: fix garbled names in `rename()`

## 0.18.0 - 2026-07-22
* Remove deprecated feature flags `abi-*`
* Rename `mount2()` to `mount()`
* Rename `spawn_mount2()` to `spawn_mount()`
* Make `Session::run()` public, and check mount option conflicts in `Session::new()`
* Add `ReplyEntry::entry_with_ttls()` to reply with distinct entry and attribute TTLs
* Add support for raw marshalling of `BackingId`s across process boundaries via `BackingId::create_raw()`,
  `BackingId::into_raw()`, `ReplyOpen::wrap_backing()`, and `ReplyCreate::wrap_backing()`
* Fix missing `allow_other` mount option on FreeBSD, which caused `EPERM` for non-owner users

## 0.17.0 - 2026-02-14

Major changes:
* Change many integer-based public API parameters to strongly-typed newtypes and bitflags. 
  This breaking changes affects many of the methods on `Filesystem`
* Change `Filesystem` trait methods to use `&self`, and require mounted filesystems to be `Send + Sync + 'static`
* Improve typed error handling across request/reply APIs
* Replace `Vec<MountOption>` mount APIs with a structured `Config` API, including ACL option handling
* Feature flags `abi-7-xx` are now ignored and will be removed in 0.18, with compatibility checks moved to runtime behavior
* Remove the old ABI-specific feature-flag surface (`abi-7-9` through `abi-7-19`, plus tooling/docs/examples references)
* Add support for multiple event loops per session, which can be enabled via `Config::n_threads`
* Add experimental async API (`AsyncFilesystem`)

Minor changes:
* Rename `BackgroundSession::join` to `umount_and_join`, returning `io::Result<()>` instead of panicking
* Add `FUSE_DEV_IOC_CLONE` support and improve passthrough descriptor handling (`ReplyCreate`, `ReplyOpen`, `BackingId`)
* Improve passthrough descriptor handling (`ReplyCreate`, `ReplyOpen`, `BackingId`)
* Add `FileType` conversion from std `FileType`
* Add option to explicitly choose `libfuse2` or `libfuse3`, prefer `libfuse3` by default
* Support building without libfuse on BSD
* Remove remaining `osxfuse` support and improve `macfuse` compatibility
* The path to the `fusermount` binary can be specified with the `FUSERMOUNT_PATH` environment variable
* `allow_root` or `allow_other` must be enabled when using `auto_unmount`
* Remove deprecated `mount` and `spawn_mount` -- use `mount2` and `spawn_mount2` instead
* Update and expand documentation

Internal changes:
* Improve Linux/BSD/macOS test coverage by migrating mount tests to `fuser-tests` and expanding CI
* Rework session lifecycle internals (handshake/session startup, destroy ordering, and unmount error propagation)

## 0.16.0 - 2025-09-12
* Add support for passthrough file descriptors
* Change `KernelConfig` capabilities flags parameters to `u64`
* Remove feature flags `abi-7-9` through `abi-7-18`
* Remove `libfuse` feature flag from defaults. Linking with libfuse can be enabled with the `libfuse` feature flag
* Improve macfuse compatibility (note that macfuse remains untested)
* Fix unsound behavior when linking with libfuse3
* Performance optimizations
* Update documentation

## 0.15.1 - 2024-11-27
* Fix crtime related panic that could occur on MacOS. See PR #322 for details.

## 0.15.0 - 2024-10-25
* Add file handle argument to `getattr()`
* Change `poll()` to take a `PollHandle` instead of a `u64`
* Add low level API for manually mounting or wrapping a fuse file descriptor into a `Session`
* Fix compatibility with MacFUSE 4.x
* Performance optimizations

## 0.14.0 - 2023-11-04
* Add support for poll
* Add support for notifications
* ABI 7.11 support is now complete

## 0.13.0 - 2023-08-16
* Remove dependency on `users` crate
* Performance optimizations

## 0.12.0 - 2022-12-13
* Add method to `Session` to unmount non-`Send` `Filesystem`s

## 0.11.1 - 2022-08-24
* Improve an error message when using libfuse2

## 0.11.0 - 2022-03-05
* Add `spawn_mount2()`
* Deprecate `spawn_mount()`

## 0.10.0 - 2022-01-06
* Improve error messages
* Support compiling with musl
* Default `link()` & `symlink()` now return EPERM instead of ENOSYS

## 0.9.1 - 2021-09-07
* `forget` and `batch_forget` no longer require that `AllowRoot` be set

## 0.9.0 - 2021-08-31
* Ensure that `Filesystem::destroy` is always called, when the filesystem is unmounted
* Remove request parameter from `Filesystem::destroy`.
* Make `fuse_forget_one` public, so that `Filesystem::batch_forget` can be implemented by users.
* Fix `batch_forget`. Previously, it always received an empty list of inodes.
* Fix `MountOption::AllowRoot`. Previously, using it resulted in a crash.
* Fix `MountOption::AutoUnmount` so that it works when `AllowRoot` and `AllowOther` are both not set.
* Make log messages more verbose (now includes the operation)

## 0.8.0 - 2021-06-11
* Deprecate `mount()`
* Remove `FileAttr.padding`. This field was added by mistake, and does nothing
* Fix crash when receiving an unknown FUSE operation type
* Minor performance optimizations

## 0.7.0 - 2021-01-10
* Support building with MacFuse 4.x on OSX
* Support configuring max_write & max_readahead via `KernelConfig` during `init`
* Support configuring filesystem timestamp granularity via `KernelConfig.set_time_granularity` during `init`
* Support requesting additional capability flags via `KernelConfig.add_capabilities` during `init`

## 0.6.0 - 2020-11-22
* Make `spawn_mount()` safe
* Change `flags` parameter of `create()`, `open()`, `opendir()`, `release()`, `releasedir()` to be signed, so that it matches
  libfuse and the associated constants in libc
* Change `flags` parameter of `setxattr()` to be signed, so that it matches libfuse
* Change `mask` parameter of `access()` to be signed, so that it matches libfuse and the associated constants in libc
* Change lock type parameter of `getlk()` and `setlk()` to be signed, so that it matches libfuse and the associated constants in libc
* Change atime & atime_now and mtime & mtime_now parameters of `setattr()` to make their relationship more obvious
* Add `lock_owner` and file `flags` parameters to `read()` and `write()`
* Add `umask` parameter to `mknod()`, `mkdir()` and `create()`
* Add `KernelConfig` parameter to `init()` to allow `Filesystem` to configure the kernel connection attributes
* Add support for `fallocate()`, `ioctl()`, `copy_file_range()`, and `lseek()`
* Add support for FUSE_BATCH_FORGET
* Add support for FUSE_READDIRPLUS
* Add support for FUSE_RENAME2
* Add FUSE_WRITE_KILL_PRIV flag for `write()`
* Add FUSE_WRITEBACK_CACHE flag
* Add FUSE_NO_OPEN_SUPPORT flag
* Add FUSE_PARALLEL_DIROPS flag
* Add FUSE_HANDLE_KILLPRIV flag
* Add FUSE_POSIX_ACL flag
* Add FUSE_ABORT_ERROR flag
* Add FUSE_NO_OPENDIR_SUPPORT flag
* Add FUSE_CACHE_SYMLINKS flag
* Add FUSE_EXPLICIT_INVAL_DATA flag
* Add FUSE_IOCTL_COMPAT_X32 flag
* Add FOPEN_CACHE_DIR flag
* Add FOPEN_STREAM flag
* Add FUSE_MAX_PAGES flag
* Add max_pages, and time_gran support to init code path (these are not currently configurable)
* Add support for ctime in `setattr()`
* Add support for timestamps before the unix epoch in `getattr()` and `setattr()`

## 0.5.0 - 2020-10-17

* Enable FUSE_BIG_WRITES for ABI >= 7.10
* Add FUSE_AUTO_INVAL_DATA constant
* Add ABI 7.20 to 7.31 feature flags. Support for these are incomplete.
* Add support for building with libfuse3
* Add support for building without libfuse/libfuse3 on Linux (i.e. there's now a pure Rust implementation of all features)
* Add `mount2()` with improved option API

## 0.4.1 - 2020-10-12

* Added new feature `serializable` that will enable serde serialization/deserialization for `FileType`, `FileAttr`

## 0.4.0 - 2020-06-18

* Forked as `fuser` crate, at https://github.com/cberner/fuser
* Add ATIME_NOW and MTIME_NOW support
* Add stubs for ioctl, fallocate, and poll for ABI 7.11

## 0.3.1 - 2017-11-08

* Offsets to `read`, `write` and `readdir` methods are signed integers now (breaking change, sorry)
* Link `libosxfuse` on macOS, `libfuse` on all other systems

## 0.3.0 - 2017-01-06

* Fix extended attribute handling (`getxattr` and `listxattr` methods changed and `ReplyXattr` was added)
* `mount` now also returns a `Result` since it may fail if the session fails to run
* Filenames are now passed as `&OsStr` in the filesystem interface
* Removed publishing of documentation on GitHub pages. Docs are now available on https://docs.rs/fuse
* Add `FileType::Socket`

## 0.2.8 - 2016-07-31

* Documentation of releases is build by CI now and made available at https://zargony.github.io/rust-fuse
* Fix `unmount` on BSD systems
* Simplified `libfuse` detection with `pkg-config`
* `ReplyDirectory::sized` was removed since it was impossible to use it safely

## 0.2.7 - 2015-09-08

* Update to latest Rust stable - no longer needs nightly Rust
* A filesystem implementation doesn't need to be `Send` anymore to be mounted synchronously
* A filesystem implementation doesn't need to be 'static anymore to be mounted asynchronously
* CI tests are covering nightly, beta and stable Rust under OSX and Linux now

## 0.2.6 - 2015-04-23

* Update to latest Rust nightly
* Fix mounting of filesystems as non-root on Linux systems

## 0.2.5 - 2015-03-21

* Update to latest Rust nightly
* `unmount` returns a `Result` now since unmounting may fail internally
* Fix `unmount` on Linux systems
* Remove deprecated file types from interface (got rid of `std::old_io`)
* Introducing `FileType`

## 0.2.4 - 2015-02-22

* Update to latest Rust nightly
* `spawn_mount` returns a `Result` now since starting a new thread may fail
* Paths are now passed using `std::path::Path` (got rid of `std::old_path`)
* FUSE options are now passed as a slice of `OsStr` rather than a slice of bytes

## 0.2.3 - 2015-01-17

* Update to latest Rust nightly

## 0.2.2 - 2015-01-14

* Update to latest Rust nightly
* Ensure that `Reply` is `Send` to support asynchronous processing
* Add CI testing under Linux

## 0.2.1 - 2015-01-07

* Update to latest Rust nightly
* Use `build.rs` and `pkg-config` to discover `libfuse` / `libosxfuse`

## 0.2.0 - 2014-12-25

Initial release

## pre-0.2.0 - 2013-10-03

No versioning (based on make, cargo and crates.io didn't exist yet)
