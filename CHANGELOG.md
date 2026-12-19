# FUSE for Rust - Changelog

## Unreleased

Breaking changes:
* `Filesystem::copy_file_range()` takes a `ReplyCopyFileRange` instead of a `ReplyWrite`, and
  answers with `copied()`, which takes the number of bytes copied as a `u64`
* `Filesystem::setxattr()` and `AsyncFilesystem::setxattr()` take a `kill_sgid` argument, which
  asks the filesystem to clear the sgid bit of the file as it sets its access ACL. The kernel
  sets it once `FUSE_POSIX_ACL` and `FUSE_SETXATTR_EXT` are negotiated, where such a request used
  to be answered `ENOTSUP`
* `Owner` has a new field, `supplementary_gid`
* `mknod()`, `mkdir()`, `symlink()`, `create()` and `tmpfile()` take a `security_contexts`
  argument, in `Filesystem` and in `AsyncFilesystem`
* `ReplyDirectoryPlus::add()` and `add_with_ttls()` no longer take an `ino` argument, which was
  ignored: the entry leads to `attr.ino`
* On Linux fuser asks for `FUSE_ASYNC_DIO` by default. `O_DIRECT` I/O submitted through AIO or
  io_uring no longer waits for the reply, and the requests of one large direct read or write are
  sent together, so that a session with several threads can get them at once and out of order.
  A direct write that the filesystem answers with fewer bytes than it was given fails with
  `EIO`, where the kernel sent the rest or returned the bytes written.
  `KernelConfig::remove_capabilities(InitFlags::FUSE_ASYNC_DIO)` in `init()` brings back the
  earlier behavior
* Remove the libfuse mount backends, and with them the `libfuse`, `libfuse2` and `libfuse3`
  features. fuser always mounts by itself, as it did without the `libfuse` feature, and building
  it no longer needs libfuse or `pkg-config`

New features:
* A single `copy_file_range(2)` can copy 4 GiB or more, on kernels with ABI 7.45 or later. Each
  copy used to be cut to just under 4 GiB
* Add `Notifier::prune()`, which asks the kernel to drop inodes that nothing uses from its cache,
  so that it forgets them and the filesystem can free what it keeps for them. It needs ABI 7.45,
  which fuser now declares
* Add `InitFlags::FUSE_HAS_SYNCFS`, which a filesystem can add in `init()` so that `syncfs(2)` and
  `sync(2)` reach `syncfs()`. The kernel offers it from ABI 7.47, which fuser now declares, and
  only to a server that opened `/dev/fuse` with `CAP_SYS_ADMIN`
* Add `InitFlags::FUSE_HAS_IO_URING_BUFPOOL` and `InitFlags::FUSE_PASSTHROUGH_V2`, which
  `add_capabilities()` refuses since fuser does not implement them
* Add `Notifier::resend()`, which asks the kernel to send again every request that the filesystem
  has not answered, for a filesystem that lost some. It needs a kernel that advertises
  `FUSE_HAS_RESEND`, which `add_capabilities()` no longer refuses
* fuser reads the extensions the kernel appends to requests from ABI 7.38, and
  `add_capabilities()` no longer refuses `FUSE_CREATE_SUPP_GROUP`. With it, the requests that
  create an inode report in `Owner::supplementary_gid` the group of the parent directory, where
  the caller is a member of it through a supplementary group
* `add_capabilities()` no longer refuses `FUSE_SECURITY_CTX` from kernels with ABI 7.38 or later.
  With it, the requests that create an inode carry the labels that a security module such as
  SELinux gives the inode, as `SecurityContext`s for the filesystem to store as extended
  attributes
* Add `ReplyDirectoryPlus::add_without_attr()` and `DirEntPlusListBuilder::add_without_attr()`,
  which add an entry to a readdirplus reply without the attributes of its inode, as readdir would.
  The kernel lists it without looking it up, so it does not count as a lookup, and it keeps its
  inode number, which programs such as Go's `os.ReadDir` need to be other than 0
* On Linux fuser asks for `FUSE_SETXATTR_EXT` by default. With it, a filesystem that negotiates
  `FUSE_POSIX_ACL` is told of `kill_sgid` without asking for anything more
* Add `KernelConfig::remove_capabilities()`, which takes back capabilities that fuser asks for by
  default, or that were added earlier

Bug fixes:
* Fix `close()` failing with `EACCES`, and `flush()` not being called, when a process of another
  user closes a file that it inherited from the session's owner. Under `SessionACL::Owner` and
  `RootAndOwner`, every request on an open handle now reaches the filesystem whoever sends it, as
  does the `syncfs()` of `sync(2)`
* Linux: fix `MountOption::Subtype` being left out of the filesystem type of a mount made by root,
  which was `fuse` instead of `fuse.<subtype>`, as it is for mounts made through fusermount
* Fix every mount with `MountOption::AutoUnmount` leaving a zombie `fusermount` process behind
  once unmounted, until the process exited
* Fix `SessionUnmounter::unmount()` doing nothing when the `SessionUnmounter` was taken before
  `Session::spawn()`: it unmounts the spawned session, which then ends
* `Errno::from()` an `io::ErrorKind`, or an `io::Error` with no OS error number, such as one that
  a library made from a kind, gives the error number that the kind stands for, such as `ENOENT`
  for `NotFound`. Both were always `EIO`
* Leave the examples out of the published crate: some are translated from libfuse's, under the
  GPL, while the crate is MIT licensed

## 0.21.0 - 2026-12-18

## Async API

This release stabilizes the async API

Breaking changes:
* The async API is no longer experimental. Remove the `experimental` feature flag, and replace
  `fuser::experimental` with `fuser::asynchronous`
* Rename `TokioAdapter` to `AsyncAdapter`, and replace `TokioAdapter::new()` with
  `AsyncAdapter::with_own_runtime()`, which requires the new `tokio` feature flag
* `AsyncFilesystem` uses native `async fn` instead of `async-trait`. Remove `#[async_trait]` from
  implementations
* `AsyncFilesystem::read()` returns a `ReadResponse` instead of filling a `Vec<u8>`
* `AsyncFilesystem::readdir()` returns the `DirEntList` that `DirEntListBuilder::build()` makes
* `DirEntListBuilder::add()` takes `(offset, name, ino, kind)`, and returns `Err(ListFull)` when
  the reply is full
* Rename `LookupResponse` to `EntryResponse`, and `GetAttrResponse` to `AttrResponse`
* `EntryResponse::new()` takes separate attribute and entry TTLs
* Rename `RequestContext::user_id()`, `group_id()` and `process_id()` to `uid()`, `gid()` and
  `pid()`
* Remove `impl From<&Request> for RequestContext`

New features:
* Add the remaining `Filesystem` operations to `AsyncFilesystem`. Every method has a default, as
  in `Filesystem`
* Add `AsyncAdapter::on_session_threads()`, which runs an `AsyncFilesystem` without tokio
* Add `AsyncAdapter::with_runtime()`, which runs an `AsyncFilesystem` on an existing tokio runtime
* Add `RequestContext::interruptible()`, for work that should stop when its request is interrupted
* Add passthrough support to the async API, via `RequestContext::open_backing()` and
  `OpenResponse::passthrough()`
* Add `FallocateFlags`, `LockType`, `Mode`, `Whence` and `XattrFlags`, used by the async API
* Add `Request::request_id()`, and deprecate `Request::unique()`

Bug fixes:
* Export `Forget`, the argument type of `Filesystem::batch_forget()`, so that it can be
  implemented
* Fix `AsyncFilesystem::read()` failing with `EIO` when it returns more data than requested
* Fix a panic when dropping an `AsyncAdapter` from async code

## 0.20.0 - 2026-12-13

## Mac support
This release improves support for MacOS

Breaking changes:
* `Filesystem::destroy()` takes `&self`, and is called before `FUSE_DESTROY` is answered, as in
  libfuse. Requests that arrive after it fail with `EIO`
* macOS: filesystems are no longer case-insensitive by default. Request
  `InitFlags::FUSE_CASE_INSENSITIVE` to enable it
* macOS: `InitFlags` only contains flags supported by macFUSE. Linux-only flags previously enabled
  unrelated macFUSE flags
* macOS: require macFUSE 5.5.0 or later and its FSKit backend, on macOS 27 or later. The kernel
  extension is no longer supported, and libfuse is no longer linked
* macOS: `SessionACL::Owner` is enforced by fuser rather than by macFUSE, as
  `SessionACL::RootAndOwner` is: it allows root, and cannot refuse what macFUSE answers from its
  caches
* Remove the `macos-no-mount` feature flag
* macOS: remove `Filesystem::getxtimes()`, `Filesystem::exchange()` and `ReplyXTimes`, which the
  FSKit backend never sends

New features:
* Add the `experimental-macos-nfs` feature, which mounts via the macOS NFS client instead of
  macFUSE (macOS 27 or later). macOS drops such a mount once it has gone five minutes without an
  answer, as when its process has gone, losing writes not yet sent to the filesystem.
  `MountOption::CUSTOM("deadtimeout=0")` keeps it until `umount -f`. With
  `MountOption::AutoUnmount`, a process forked when mounting unmounts it by force once the mounting
  process has gone. Files that the mounting process had mapped into memory as it mounted stay in
  use until the mount goes. See `docs/macos-nfs.md`
* Add `Filesystem::interrupt()` for `FUSE_INTERRUPT`. As in libfuse, an interrupt reaches the
  filesystem only once its request has been passed to its handler, and one answered `EAGAIN` is
  passed on again later
* Add `Filesystem::flock()` for BSD `flock(2)` locks
* Add `ReplyCreate::created_with_ttls()` and `ReplyDirectoryPlus::add_with_ttls()`
* Add `ReplyData::data_vectored()`
* Add `KernelConfig::set_request_timeout()` for `FUSE_REQUEST_TIMEOUT` (Linux 6.14)
* Add `InitFlags::FUSE_ACCESS_EXTENDED` and `InitFlags::FUSE_NODE_RWLOCK` on macOS
* macOS: support `Config::n_threads`

Bug fixes:
* macOS: `spawn_mount()` and `Session::spawn()` wait for the mount to complete, and return an
  error if it fails
* macOS: fix a hang when dropping a session before its mount completed
* macOS: fix `mount()` and `Session::run()` returning `Ok(())` when the mount fails
* macOS: improve mount error messages
* Fix `SessionUnmounter::unmount()` and `Session::unmount()` so they can be retried after failing
* macOS: fix relative mount points
* macOS: fix unmounting an unrelated filesystem mounted at the same path
* macOS: force unmount a filesystem that is still in use when its session ends, instead of leaving
  it mounted with nothing to serve it
* macOS: close the macFUSE connection as soon as the session's event loop ends
* Fix a read of uninitialized memory when mounting through `fusermount`
* Fix "Failed to send FUSE reply" errors logged for interrupted requests with `clone_fd`
* Fix the kernel sending `FUSE_INTERRUPT` for every interrupted request on sessions not owned by
  root
* Fix a request hanging forever on NetBSD when its reply did not fit in perfused's socket buffer
* Fix building for Android without the `libfuse` feature
* Fix building for NetBSD, DragonFly and OpenBSD
* Raise the minimum versions of dependencies to ones that are tested
* Allow `MountOption::AutoUnmount` with `SessionACL::Owner` when running as root, or with
  fusermount3 3.15 or later
* Improve the error message when `MountOption::AutoUnmount` requires a missing mount helper
* macOS: refuse other users' requests with `SessionACL::Owner` and `SessionACL::RootAndOwner`
* macOS: ignore `MountOption::AutoUnmount`, `MountOption::Subtype` and `MountOption::DirSync`,
  which macFUSE does not support
* macOS: fix the INIT reply size and RENAME parsing to match the negotiated protocol
* macOS: fix a panic in `setattr()` with a `crtime`, `chgtime` or `bkuptime` before 1970
* Document that `SessionACL::RootAndOwner` is enforced in userspace, and does not protect data
  cached by the kernel
* Document that `Session::from_fd()` and `Session::as_fd()` are not supported on macOS
* Document that FUSE-T is not supported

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
