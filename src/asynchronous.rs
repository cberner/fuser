//! An async API for writing a filesystem.
//!
//! [`AsyncFilesystem`] is the async counterpart of [`Filesystem`]. Its methods are named as
//! those of `Filesystem` are and do what those do, with these differences:
//!
//! * A method is an `async fn` that returns its answer, where a method of `Filesystem` is
//!   given a reply object to answer with. An error is returned as an [`Errno`].
//! * A method is given a [`RequestContext`] where one of `Filesystem` is given a [`Request`].
//! * There is no `interrupt()` method. A method is never dropped when the kernel interrupts
//!   its request. Only what it runs within [`RequestContext::interruptible`] is.
//!   [`AsyncFilesystem`] says more about it.
//! * `forget()` is given all the forgets of a request, and there is no `batch_forget()`.
//!
//! # Mounting
//!
//! A session serves a [`Filesystem`], and [`AsyncAdapter`] makes one of an
//! [`AsyncFilesystem`]. The adapter is mounted as any other filesystem is:
//!
//! ```no_run
//! use fuser::asynchronous::{AsyncAdapter, AsyncFilesystem, AttrResponse, RequestContext, Result};
//! use fuser::{Config, Errno, FileHandle, INodeNo};
//!
//! struct Empty;
//!
//! impl AsyncFilesystem for Empty {
//!     async fn getattr(
//!         &self,
//!         _context: &RequestContext,
//!         _ino: INodeNo,
//!         _file_handle: Option<FileHandle>,
//!     ) -> Result<AttrResponse> {
//!         Err(Errno::ENOENT)
//!     }
//! }
//!
//! fn main() -> std::io::Result<()> {
//!     let adapter = AsyncAdapter::on_session_threads(Empty);
//!     fuser::mount(adapter, "/mnt/empty", &Config::default())
//! }
//! ```
//!
//! `examples/async_hello.rs` in the repository is a filesystem with one file in it.
//!
//! # How the methods run
//!
//! [`AsyncAdapter::on_session_threads`] runs each method on the session thread that read its
//! request.
//!
//! With the `tokio` feature of fuser, `AsyncAdapter::with_own_runtime()` and
//! `AsyncAdapter::with_runtime()` run each method as a task of a tokio runtime instead.
//! Without the feature, fuser does not depend on tokio.
//!
//! [`AsyncAdapter`] says what else differs between the two.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::mem;
use std::ops::Deref;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use std::time::SystemTime;

use log::error;
use log::warn;
use parking_lot::Mutex;
#[cfg(feature = "tokio")]
use tokio::runtime::Handle;

use crate::AccessFlags;
use crate::BackingId;
use crate::BsdFileFlags;
use crate::CopyFileRangeFlags;
use crate::Errno;
use crate::FallocateFlags;
use crate::FileAttr;
use crate::FileHandle;
use crate::FileType;
use crate::Filesystem;
use crate::FopenFlags;
use crate::Forget;
use crate::Generation;
use crate::INodeNo;
use crate::IoctlFlags;
use crate::KernelConfig;
use crate::LockOwner;
use crate::LockType;
use crate::Mode;
use crate::OpenFlags;
use crate::Owner;
use crate::PollEvents;
use crate::PollFlags;
use crate::PollNotifier;
use crate::RenameFlags;
use crate::ReplyAttr;
use crate::ReplyBmap;
use crate::ReplyCopyFileRange;
use crate::ReplyCreate;
use crate::ReplyData;
use crate::ReplyDirectory;
use crate::ReplyDirectoryPlus;
use crate::ReplyEmpty;
use crate::ReplyEntry;
use crate::ReplyIoctl;
use crate::ReplyLock;
use crate::ReplyLseek;
use crate::ReplyOpen;
use crate::ReplyPoll;
use crate::ReplyStatfs;
use crate::ReplyStatx;
use crate::ReplyWrite;
use crate::ReplyXattr;
use crate::Request;
use crate::RequestId;
use crate::SecurityContext;
use crate::StatxAttr;
use crate::StatxMask;
use crate::TimeOrNow;
use crate::Whence;
use crate::WriteFlags;
use crate::XattrFlags;
use crate::channel::ChannelSender;
use crate::ll::ResponseData;
use crate::ll::reply;
use crate::ll::reply::mode_from_kind_and_perm;

/// What a method of [`AsyncFilesystem`] returns: its answer, or the error that the request is
/// answered with
pub type Result<T> = std::result::Result<T, Errno>;

/// Whether a request was interrupted, as its [`RequestContext`] and the adapter running it share
#[derive(Debug, Default)]
struct Interrupt {
    interrupted: AtomicBool,
    /// Wake the futures of [`RequestContext::interruptible`] that wait, which are all that
    /// wait for an interrupt. A method may run several at once, each with a waker of its own
    wakers: Mutex<Vec<Waker>>,
}

impl Interrupt {
    fn interrupt(&self) {
        self.interrupted.store(true, Ordering::SeqCst);
        // Taken once the request is interrupted, so that `poll_interrupted` either sees that
        // it is or has left its waker here by now
        let wakers = mem::take(&mut *self.wakers.lock());
        for waker in wakers {
            waker.wake();
        }
    }

    /// Whether the request was interrupted. If it was not, `cx` is woken once it is
    fn poll_interrupted(&self, cx: &mut Context<'_>) -> bool {
        if self.interrupted.load(Ordering::SeqCst) {
            return true;
        }
        let mut wakers = self.wakers.lock();
        if !wakers.iter().any(|kept| kept.will_wake(cx.waker())) {
            wakers.push(cx.waker().clone());
        }
        drop(wakers);
        // Checked again: an interrupt that came since the first check found no waker to wake
        self.interrupted.load(Ordering::SeqCst)
    }
}

/// What a method of [`AsyncFilesystem`] is told of the request that it answers: who makes it,
/// and which request it is
#[derive(Debug)]
pub struct RequestContext {
    uid: Option<u32>,
    gid: Option<u32>,
    pid: u32,
    request_id: RequestId,
    interrupt: Arc<Interrupt>,
    /// The device of the session, in the methods that may register a backing file with it
    channel: Option<ChannelSender>,
}

impl RequestContext {
    /// The context of `req`
    fn of(req: &Request) -> Self {
        Self::new(req.uid(), req.gid(), req.pid(), req.request_id())
    }

    fn new(uid: Option<u32>, gid: Option<u32>, pid: u32, request_id: RequestId) -> Self {
        Self {
            uid,
            gid,
            pid,
            request_id,
            interrupt: Arc::default(),
            channel: None,
        }
    }

    /// The user making the request, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    pub fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// The group the user belongs to, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    pub fn gid(&self) -> Option<u32> {
        self.gid
    }

    /// The process ID of the process that made the request
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The unique ID of the request
    pub fn request_id(&self) -> RequestId {
        self.request_id
    }

    /// Register an open file with the kernel as a backing file, so that a file of this
    /// filesystem can be opened in passthrough mode: see [`OpenResponse::passthrough`].
    ///
    /// This works in [`open`](AsyncFilesystem::open), [`create`](AsyncFilesystem::create)
    /// and [`tmpfile`](AsyncFilesystem::tmpfile), which are the methods that can answer
    /// with a backing file. In any other method it fails with
    /// [`io::ErrorKind::Unsupported`].
    ///
    /// The kernel allows an inode only one backing file at a time. While an inode is open in
    /// passthrough mode, every further open of it has to answer with the same `BackingId`,
    /// so keep the `BackingId`, for example in a map by inode, and reuse it. Drop it once
    /// the last open file that uses it is released, which tells the kernel to forget the
    /// backing file. An open that answers with a second backing file for the inode, or
    /// with a `BackingId` that has been dropped, fails with `EIO`.
    ///
    /// Passthrough needs Linux 6.9 or later. [`init`](AsyncFilesystem::init) has to ask for
    /// `InitFlags::FUSE_PASSTHROUGH` and set
    /// [`KernelConfig::set_max_stack_depth`], and the kernel lets only a process with
    /// `CAP_SYS_ADMIN` register a backing file.
    pub fn open_backing(&self, fd: impl AsFd) -> io::Result<BackingId> {
        self.backing_channel()?.open_backing(fd.as_fd())
    }

    /// Take over a backing file that was registered with the kernel by other means, such as
    /// [`BackingId::create_raw`], as a `BackingId` to answer with. `id` is the raw id that
    /// the kernel gave it.
    ///
    /// The returned `BackingId` owns the registration, and ends it when it is dropped. Call
    /// [`BackingId::into_raw`] to take the ownership back. Like
    /// [`open_backing`](Self::open_backing), this works only in the methods that open a
    /// file.
    ///
    /// # Safety
    ///
    /// `id` must be registered with this session, and must not be closed by anything else
    /// while the returned `BackingId` exists.
    pub unsafe fn wrap_backing(&self, id: u32) -> io::Result<BackingId> {
        let channel = self.backing_channel()?;
        Ok(unsafe { channel.wrap_backing(id) })
    }

    fn backing_channel(&self) -> io::Result<&ChannelSender> {
        self.channel.as_ref().ok_or_else(|| {
            let only_at_open = "a backing file is registered in open(), create() or tmpfile()";
            io::Error::new(io::ErrorKind::Unsupported, only_at_open)
        })
    }

    /// Runs `future`, unless the request is [interrupted](AsyncFilesystem#interrupted-requests)
    /// first. For a part of a method that may wait long, such as a wait for a lock, or for a
    /// server that may not answer.
    ///
    /// If the request is interrupted while `future` runs, `future` is dropped where it waits,
    /// and this returns `Err(EINTR)`. If the request was interrupted before, `future` is not
    /// run at all, and this returns `Err(EINTR)` at once. Otherwise this returns what `future`
    /// does.
    ///
    /// The method goes on after an error as it chooses. Returning the error, as `?` does,
    /// answers the request `EINTR`. What `future` did before it was dropped stays done, as
    /// with any future that is dropped.
    ///
    /// In [`flush`](AsyncFilesystem::flush), this never returns an error: see there why.
    pub async fn interruptible<F: Future>(&self, future: F) -> Result<F::Output> {
        let mut future = pin!(future);
        poll_fn(|cx| {
            if self.interrupt.poll_interrupted(cx) {
                return Poll::Ready(Err(Errno::EINTR));
            }
            future.as_mut().poll(cx).map(Ok)
        })
        .await
    }
}

/// Collects the entries that [`AsyncFilesystem::readdir`] answers with.
///
/// `readdir()` is given a builder that is empty, and that has room for as many bytes of
/// entries as the kernel asked for. The method adds entries with [`add()`](Self::add),
/// and then returns the list that [`build()`](Self::build) makes of them.
#[derive(Debug)]
pub struct DirEntListBuilder {
    entries: reply::DirEntList,
}

impl DirEntListBuilder {
    /// Adds an entry to the reply.
    ///
    /// `name` is the name of the entry, and `ino` and `kind` are the inode it leads to and
    /// that inode's type.
    ///
    /// `offset` is a number that the filesystem chooses for the entry. When the kernel
    /// wants the entries that come after this one, it calls
    /// [`readdir`](AsyncFilesystem::readdir) again with this number as its `offset`.
    ///
    /// Returns `Err(ListFull)` if the entry did not fit in the reply. The entry was then not
    /// added, and the filesystem should stop adding entries.
    pub fn add<T: AsRef<OsStr>>(
        &mut self,
        offset: u64,
        name: T,
        ino: INodeNo,
        kind: FileType,
    ) -> std::result::Result<(), ListFull> {
        let entry = reply::DirEntry::new(ino, reply::DirEntOffset(offset), kind, name.as_ref());
        if self.entries.push(&entry) {
            Err(ListFull)
        } else {
            Ok(())
        }
    }

    /// Bytes still available for entries in this reply.
    ///
    /// Before any entry is added, this is the size of the buffer that the kernel asked
    /// for. Each entry takes a fixed header plus its name, rounded up for alignment. A
    /// filesystem that has to fetch the entries can use this number to fetch no more than
    /// will fit. [`add()`](Self::add) still decides whether a particular entry fits.
    pub fn remaining_capacity(&self) -> usize {
        self.entries.remaining_capacity()
    }

    /// Makes the list of the entries that were added, for
    /// [`readdir`](AsyncFilesystem::readdir) to return.
    #[must_use]
    pub fn build(self) -> DirEntList {
        DirEntList(self.entries)
    }
}

/// That an entry did not fit in the reply, from [`DirEntListBuilder::add`] and
/// [`DirEntPlusListBuilder::add`]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListFull;

/// The entries of a directory: the response from [`AsyncFilesystem::readdir`].
///
/// [`DirEntListBuilder::build`] makes one.
#[derive(Debug)]
pub struct DirEntList(reply::DirEntList);

/// Collects the entries that [`AsyncFilesystem::readdirplus`] answers with.
///
/// `readdirplus()` is given a builder that is empty, and that has room for as many bytes
/// of entries as the kernel asked for. The method adds entries with [`add()`](Self::add),
/// and then returns the list that [`build()`](Self::build) makes of them.
#[derive(Debug)]
pub struct DirEntPlusListBuilder {
    entries: reply::DirEntPlusList,
}

impl DirEntPlusListBuilder {
    /// Adds an entry, with the attributes of its file, to the reply.
    ///
    /// `name` is the name of the entry. `entry` is what
    /// [`lookup`](AsyncFilesystem::lookup) would answer for that name.
    ///
    /// `offset` is a number that the filesystem chooses for the entry. When the kernel
    /// wants the entries that come after this one, it calls
    /// [`readdirplus`](AsyncFilesystem::readdirplus) again with this number as its
    /// `offset`.
    ///
    /// Returns `Err(ListFull)` if the entry did not fit in the reply. The entry was then not
    /// added, and the filesystem should stop adding entries.
    pub fn add<T: AsRef<OsStr>>(
        &mut self,
        offset: u64,
        name: T,
        entry: &EntryResponse,
    ) -> std::result::Result<(), ListFull> {
        let full = self.entries.push(&reply::DirEntryPlus::new(
            entry.generation,
            reply::DirEntOffset(offset),
            name.as_ref(),
            entry.entry_ttl,
            (&entry.attr).into(),
            entry.attr_ttl,
        ));
        if full { Err(ListFull) } else { Ok(()) }
    }

    /// Adds an entry without the attributes of its file, as [`DirEntListBuilder::add`]
    /// does.
    ///
    /// The kernel lists the entry but does not look it up: it caches nothing about the
    /// inode, and the entry does not count as a lookup. A later `stat(2)` or `open(2)` of it
    /// calls [`lookup`](AsyncFilesystem::lookup). This suits an entry whose attributes are
    /// not at hand.
    ///
    /// `ino` is the inode number that programs listing the directory see. Some of them,
    /// such as Go's `os.ReadDir`, skip an entry whose number is 0.
    ///
    /// Returns `Err(ListFull)` if the entry did not fit in the reply, as `add()` does.
    pub fn add_without_attr<T: AsRef<OsStr>>(
        &mut self,
        offset: u64,
        name: T,
        ino: INodeNo,
        kind: FileType,
    ) -> std::result::Result<(), ListFull> {
        let entry = reply::DirEntry::new(ino, reply::DirEntOffset(offset), kind, name.as_ref());
        if self.entries.push_without_attr(&entry) {
            Err(ListFull)
        } else {
            Ok(())
        }
    }

    /// Bytes still available for entries in this reply.
    ///
    /// Before any entry is added, this is the size of the buffer that the kernel asked
    /// for. Each entry takes a fixed header plus its name, rounded up for alignment. A
    /// filesystem that has to fetch the attributes of each entry can use this number to
    /// fetch no more than will fit. [`add()`](Self::add) still decides whether a
    /// particular entry fits.
    pub fn remaining_capacity(&self) -> usize {
        self.entries.remaining_capacity()
    }

    /// Makes the list of the entries that were added, for
    /// [`readdirplus`](AsyncFilesystem::readdirplus) to return.
    #[must_use]
    pub fn build(self) -> DirEntPlusList {
        DirEntPlusList(self.entries)
    }
}

/// The entries of a directory, each with the attributes of its file: the response from
/// [`AsyncFilesystem::readdirplus`].
///
/// [`DirEntPlusListBuilder::build`] makes one.
#[derive(Debug)]
pub struct DirEntPlusList(reply::DirEntPlusList);

/// A directory entry and the inode it leads to: the response from
/// [`lookup`](AsyncFilesystem::lookup), which finds one, and from
/// [`mknod`](AsyncFilesystem::mknod), [`mkdir`](AsyncFilesystem::mkdir),
/// [`symlink`](AsyncFilesystem::symlink), [`create`](AsyncFilesystem::create) and
/// [`link`](AsyncFilesystem::link), which make one
#[derive(Debug)]
pub struct EntryResponse {
    attr_ttl: Duration,
    entry_ttl: Duration,
    attr: FileAttr,
    generation: Generation,
}

impl EntryResponse {
    /// An entry that leads to the inode with the attributes `attr`.
    ///
    /// * `attr_ttl` is the time for which the kernel may cache the attributes, before it asks
    ///   for them again with [`getattr`](AsyncFilesystem::getattr).
    /// * `entry_ttl` is the time for which the kernel may take the name to lead to this
    ///   inode, before it asks again with [`lookup`](AsyncFilesystem::lookup).
    /// * `generation` tells this inode from one that had its number before it. See
    ///   [`Generation`] for when that matters.
    pub fn new(
        attr_ttl: Duration,
        entry_ttl: Duration,
        attr: FileAttr,
        generation: Generation,
    ) -> Self {
        Self {
            attr_ttl,
            entry_ttl,
            attr,
            generation,
        }
    }
}

/// The attributes of a file: the response from [`AsyncFilesystem::getattr`], which reads
/// them, and from [`AsyncFilesystem::setattr`], which changes them
#[derive(Debug)]
pub struct AttrResponse {
    ttl: Duration,
    attr: FileAttr,
}

impl AttrResponse {
    /// The attributes `attr`. `ttl` is the time for which the kernel may cache them, before
    /// it asks for them again with [`getattr`](AsyncFilesystem::getattr).
    pub fn new(ttl: Duration, attr: FileAttr) -> Self {
        Self { ttl, attr }
    }
}

/// Response from [`AsyncFilesystem::statx`]
#[derive(Debug)]
pub struct StatxResponse {
    ttl: Duration,
    attr: StatxAttr,
}

impl StatxResponse {
    /// `attr` holds the attributes of the file, and `ttl` is how long the kernel may cache
    /// them.
    ///
    /// A [`StatxAttr`] is a [`FileAttr`] plus the fields that only `statx(2)` reports, such
    /// as the time the file was created. A `FileAttr` converts into a `StatxAttr` that has
    /// none of those extra fields set.
    pub fn new(ttl: Duration, attr: StatxAttr) -> Self {
        Self { ttl, attr }
    }
}

/// What a [`setattr`](AsyncFilesystem::setattr) is to change of a file's attributes: each
/// one that is set here, and no other.
///
/// It is `#[non_exhaustive]`, so that the attributes of later kernels can be added: create
/// one with `SetAttr::default()`, as for a test, and set its fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct SetAttr {
    /// The permissions, as `chmod(2)` changes them
    pub mode: Option<Mode>,
    /// The owning user, as `chown(2)` changes it
    pub uid: Option<u32>,
    /// The owning group, as `chown(2)` changes it
    pub gid: Option<u32>,
    /// The size, as `truncate(2)` changes it: what the file holds beyond it is cut off, and
    /// what it gains reads as zeros
    pub size: Option<u64>,
    /// The time of the last access, as `utimensat(2)` changes it
    pub atime: Option<TimeOrNow>,
    /// The time of the last modification, as `utimensat(2)` changes it
    pub mtime: Option<TimeOrNow>,
    /// The time of the last change of the inode. The kernel sets it only where it keeps the
    /// times of a file itself, as with the `FUSE_WRITEBACK_CACHE` capability of Linux
    pub ctime: Option<SystemTime>,
    /// The time of creation (macOS only)
    pub crtime: Option<SystemTime>,
    /// The time of the last change of the attributes (macOS only)
    pub chgtime: Option<SystemTime>,
    /// The time of the last backup (macOS only)
    pub bkuptime: Option<SystemTime>,
    /// The flags of `chflags(2)` (macOS only)
    pub flags: Option<BsdFileFlags>,
}

/// Response from [`AsyncFilesystem::open`] and [`AsyncFilesystem::opendir`]
#[derive(Debug)]
pub struct OpenResponse {
    file_handle: FileHandle,
    flags: FopenFlags,
    /// The id of the `BackingId` of an open in passthrough mode, and 0 of any other
    backing_id: u32,
}

impl OpenResponse {
    /// `file_handle` is given to every later request on this open file or directory, up to
    /// and including its release. A filesystem that keeps nothing per open can use any value.
    /// `flags` say how the kernel is to treat it, such as whether to cache its data.
    ///
    /// # Panics
    /// When `flags` contains `FOPEN_PASSTHROUGH`. Use [`passthrough`](Self::passthrough)
    /// to open a file in passthrough mode.
    pub fn new(file_handle: FileHandle, flags: FopenFlags) -> Self {
        assert!(
            !flags.contains(FopenFlags::FOPEN_PASSTHROUGH),
            "use OpenResponse::passthrough() to open a file in passthrough mode"
        );
        Self {
            file_handle,
            flags,
            backing_id: 0,
        }
    }

    /// Open a file in passthrough mode: the kernel reads and writes the backing file
    /// itself, without the data passing through the filesystem.
    ///
    /// `file_handle` and `flags` are as for [`new`](Self::new), and `FOPEN_PASSTHROUGH` is
    /// added to the flags. `backing_id` is the backing file, as registered with
    /// [`RequestContext::open_backing`]. It is only borrowed here: the filesystem has to
    /// keep the `BackingId` until the file is released, as described there. A `BackingId`
    /// that the method drops when it returns is gone before the kernel has the answer, and
    /// the open fails with `EIO`.
    ///
    /// The kernel can still send some reads of the file to
    /// [`read`](AsyncFilesystem::read), such as those that fill the page cache for
    /// `readahead(2)`. Keep what it takes to answer them, such as the backing file itself,
    /// while the file is open.
    ///
    /// Only regular files can be opened this way. For a directory, the kernel ignores it.
    pub fn passthrough(file_handle: FileHandle, flags: FopenFlags, backing_id: &BackingId) -> Self {
        Self {
            file_handle,
            flags: flags | FopenFlags::FOPEN_PASSTHROUGH,
            backing_id: backing_id.backing_id,
        }
    }
}

/// Response from [`AsyncFilesystem::read`]
pub struct ReadResponse {
    data: Box<dyn AsRef<[u8]> + Send>,
}

impl ReadResponse {
    /// `data` holds the bytes that were read. The kernel is answered with them from where
    /// they are, and `data` is dropped once it has been. A `Vec<u8>` will do. So will what
    /// shares or lends bytes that exist already, without a copy of them: an `Arc<[u8]>`, a
    /// `&'static [u8]`, or a buffer from a pool of the filesystem's own, which goes back to
    /// the pool when dropped.
    ///
    /// `data` may hold more bytes than the read asked for, such as all of the file from the
    /// offset of the read on. The kernel is then answered with as many as it asked for,
    /// from the start of `data`.
    pub fn new(data: impl AsRef<[u8]> + Send + 'static) -> Self {
        Self {
            data: Box::new(data),
        }
    }

    fn data(&self) -> &[u8] {
        // Of what is in the box, not of the box
        (*self.data).as_ref()
    }
}

impl fmt::Debug for ReadResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadResponse")
            .field("len", &self.data().len())
            .finish()
    }
}

/// The data of a write request, as [`AsyncFilesystem::write`] is given it. It derefs to the
/// bytes.
///
/// It is owned, so that it can outlive the call: it can be sent to a task that writes it
/// out, or given to [`ReadResponse::new`] to answer a read with. Its buffer may be one that
/// fuser uses again once this is dropped, and may be larger than the data, so copy out what
/// is kept for long.
pub struct WriteData {
    data: Vec<u8>,
}

impl WriteData {
    fn copy_of(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
        }
    }
}

impl Deref for WriteData {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl AsRef<[u8]> for WriteData {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl fmt::Debug for WriteData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteData")
            .field("len", &self.len())
            .finish()
    }
}

/// Response from [`AsyncFilesystem::ioctl`]
#[derive(Debug)]
pub struct IoctlResponse {
    result: i32,
    data: Vec<u8>,
}

impl IoctlResponse {
    /// `result` is what `ioctl(2)` returns to its caller, which is 0 for most commands. A
    /// `result` below 0 is the negative of an errno, and the call fails with that errno.
    ///
    /// `data` is what the command gives back to the caller, and is empty for a command
    /// that gives nothing back. It may be shorter than the `out_size` that was asked for,
    /// but not longer: the kernel then fails the call with `EIO`.
    pub fn new(result: i32, data: Vec<u8>) -> Self {
        Self { result, data }
    }
}

/// Response from [`AsyncFilesystem::statfs`]: the fields of `statvfs(3)`.
///
/// It is `#[non_exhaustive]`: create one with `StatfsResponse::default()`, which describes an
/// empty filesystem, and set its fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct StatfsResponse {
    /// The size of the filesystem, in units of `frsize` bytes
    pub blocks: u64,
    /// How much of the filesystem is free, in units of `frsize` bytes
    pub bfree: u64,
    /// How much of what is free an unprivileged user may use, in units of `frsize` bytes
    pub bavail: u64,
    /// The number of inodes
    pub files: u64,
    /// How many of the inodes are free
    pub ffree: u64,
    /// The preferred size of a read or a write, in bytes
    pub bsize: u32,
    /// The greatest length of a file name
    pub namelen: u32,
    /// The size of the units of `blocks`, `bfree` and `bavail`, in bytes
    pub frsize: u32,
}

impl Default for StatfsResponse {
    /// An empty filesystem, as the default of [`Filesystem::statfs`] describes
    fn default() -> Self {
        Self {
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            bsize: 512,
            namelen: 255,
            frsize: 0,
        }
    }
}

/// Response from [`AsyncFilesystem::getlk`]: a lock that is held on a file
#[derive(Debug)]
pub struct LockResponse {
    start: u64,
    end: u64,
    lock_type: LockType,
    pid: u32,
}

impl LockResponse {
    /// `start` and `end` are the first and the last byte that the lock covers. `lock_type`
    /// is [`LockType::Read`] or [`LockType::Write`], and `pid` is the process that holds
    /// the lock.
    pub fn new(start: u64, end: u64, lock_type: LockType, pid: u32) -> Self {
        Self {
            start,
            end,
            lock_type,
            pid,
        }
    }
}

/// The requests that can be interrupted, with what tells each that it was
type Interruptible = Mutex<HashMap<RequestId, Arc<Interrupt>>>;

/// A request that can be interrupted, until this is dropped
struct InterruptibleRequest {
    interruptible: Arc<Interruptible>,
    request_id: RequestId,
}

impl InterruptibleRequest {
    /// Runs `method`, during which an interrupt of the request reaches its context. The
    /// request cannot be interrupted afterwards
    async fn run<O>(self, method: impl Future<Output = O>) -> O {
        method.await
    }
}

impl Drop for InterruptibleRequest {
    fn drop(&mut self) {
        self.interruptible.lock().remove(&self.request_id);
    }
}

/// The type of lock that a request names with a constant of `fcntl(2)`, or `None` if it
/// names none
fn parse_lock_type(raw: i32) -> Option<LockType> {
    // The constants are of another type on macOS and FreeBSD
    #[allow(clippy::unnecessary_cast)]
    const TYPES: [(i32, LockType); 3] = [
        (libc::F_RDLCK as i32, LockType::Read),
        (libc::F_WRLCK as i32, LockType::Write),
        (libc::F_UNLCK as i32, LockType::Unlock),
    ];
    let named = TYPES.iter().find(|(constant, _)| *constant == raw);
    named.map(|(_, lock_type)| *lock_type)
}

/// The constant of `fcntl(2)` that a reply names a type of lock with
#[allow(clippy::unnecessary_cast)]
fn raw_lock_type(lock_type: LockType) -> i32 {
    match lock_type {
        LockType::Read => libc::F_RDLCK as i32,
        LockType::Write => libc::F_WRLCK as i32,
        LockType::Unlock => libc::F_UNLCK as i32,
    }
}

/// The permission bits of `mode`, without the type of file that a mode holds too
/// The security contexts of a request that creates an inode, copied out of the request for
/// the filesystem method that runs after its buffer is reused
struct Labels(Vec<(OsString, Vec<u8>)>);

impl Labels {
    fn of(contexts: &[SecurityContext<'_>]) -> Self {
        Self(
            contexts
                .iter()
                .map(|context| (context.name.to_os_string(), context.value.to_vec()))
                .collect(),
        )
    }

    fn contexts(&self) -> Vec<SecurityContext<'_>> {
        self.0
            .iter()
            .map(|(name, value)| SecurityContext { name, value })
            .collect()
    }
}

fn permissions(mode: u32) -> Mode {
    Mode::from_bits_truncate(mode as u16)
}

/// The type of file that `mode` is of, or `None` if it is of no type there is. A mode of no
/// type at all is a regular file's, as it is for `mknod(2)`
fn file_type(mode: u32) -> Option<FileType> {
    // What is left of a mode without its permissions is its type
    let kind = mode & !u32::from(Mode::all().bits());
    if kind == 0 {
        return Some(FileType::RegularFile);
    }
    let kinds = [
        FileType::NamedPipe,
        FileType::CharDevice,
        FileType::BlockDevice,
        FileType::Directory,
        FileType::RegularFile,
        FileType::Symlink,
        FileType::Socket,
    ];
    let is_kind = |of: &FileType| mode_from_kind_and_perm(*of, 0) == kind;
    kinds.into_iter().find(is_kind)
}

/// The `whence` of an lseek request, unless it is of neither kind that a filesystem is asked
/// about
#[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
fn seek_whence(whence: i32) -> Option<Whence> {
    match whence {
        libc::SEEK_DATA => Some(Whence::Data),
        libc::SEEK_HOLE => Some(Whence::Hole),
        _ => None,
    }
}

/// NetBSD and OpenBSD have no `SEEK_DATA` and no `SEEK_HOLE`, so there a filesystem is asked
/// about no lseek
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
fn seek_whence(_whence: i32) -> Option<Whence> {
    None
}

/// Answers a request with the entry that its method found or made
fn reply_entry(reply: ReplyEntry, entry: Result<EntryResponse>) {
    match entry {
        Ok(EntryResponse {
            attr_ttl,
            entry_ttl,
            attr,
            generation,
        }) => reply.entry_with_ttls(&attr_ttl, &entry_ttl, &attr, generation),
        Err(e) => reply.error(e),
    }
}

/// Answers a request with the entry that its method made and the file that it opened
fn reply_created(reply: ReplyCreate, created: Result<(EntryResponse, OpenResponse)>) {
    match created {
        Ok((entry, opened)) => reply.created_raw(
            &entry.attr_ttl,
            &entry.entry_ttl,
            &entry.attr,
            entry.generation,
            opened.file_handle,
            opened.flags,
            opened.backing_id,
        ),
        Err(e) => reply.error(e),
    }
}

/// Answers a request to open a file or a directory
fn reply_opened(reply: ReplyOpen, opened: Result<OpenResponse>) {
    match opened {
        Ok(opened) => reply.opened_raw(opened.file_handle, opened.flags, opened.backing_id),
        Err(e) => reply.error(e),
    }
}

/// Answers a request for the value of an extended attribute, or for the names of them all,
/// which `data` is. The kernel asks for the length alone by a `size` of 0, and otherwise for
/// no more than `size` bytes
fn reply_xattr(reply: ReplyXattr, size: u32, data: &[u8]) {
    match u32::try_from(data.len()) {
        Ok(len) if size == 0 => reply.size(len),
        Ok(len) if len <= size => reply.data(data),
        _ => reply.error(Errno::ERANGE),
    }
}

/// Runs each method of a filesystem as a task of a tokio runtime
#[cfg(feature = "tokio")]
mod tokio_executor {
    use std::io;
    use std::panic::resume_unwind;
    use std::sync::Arc;
    use std::thread;

    use tokio::runtime::Handle;
    use tokio::runtime::Runtime;
    use tokio::sync::RwLock;

    #[derive(Debug)]
    pub(super) struct TokioExecutor {
        /// The runtime that the methods run on
        runtime: Handle,
        /// The runtime that `new()` started, which is shut down with the executor. `None`
        /// for one that was given its runtime, which is the caller's to shut down
        owned_runtime: Option<Runtime>,
        /// Held for reading by each task that runs a method, and for writing by `finish`,
        /// which waits for them all that way
        running: Arc<RwLock<()>>,
    }

    impl TokioExecutor {
        /// On a multi-thread runtime of its own, with every driver that tokio is built with
        /// enabled
        pub(super) fn new() -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            Self {
                runtime: runtime.handle().clone(),
                owned_runtime: Some(runtime),
                running: Arc::default(),
            }
        }

        /// On `runtime`, which is the caller's
        pub(super) fn on(runtime: Handle) -> Self {
            Self {
                runtime,
                owned_runtime: None,
                running: Arc::default(),
            }
        }

        /// Runs `method` in a task that `finish` waits for
        pub(super) fn spawn(&self, method: impl Future<Output = ()> + Send + 'static) {
            // Taken before the handler returns: `finish` follows the handlers, but not the
            // tasks they start. Never refused, as only `finish` holds it for writing, and no
            // handler runs once that is called
            let running = self.running.clone().try_read_owned();
            self.runtime.spawn(async move {
                let _running = running;
                method.await;
            });
        }

        /// Runs `future` in the runtime and waits for it. Where this thread is in a runtime
        /// already, as when a session is created in async code, `Handle::block_on` would
        /// panic, and another thread waits in its place: the error is that of starting it
        pub(super) fn block_on<O: Send>(
            &self,
            future: impl Future<Output = O> + Send,
        ) -> io::Result<O> {
            if Handle::try_current().is_err() {
                return Ok(self.runtime.block_on(future));
            }
            thread::scope(|scope| {
                let waiting = thread::Builder::new()
                    .name("fuser-async".to_string())
                    .spawn_scoped(scope, || self.runtime.block_on(future))?;
                Ok(waiting.join().unwrap_or_else(|panic| resume_unwind(panic)))
            })
        }

        /// Runs `last` once every task that `spawn` started has completed, and waits for it
        pub(super) fn finish(&self, last: impl Future<Output = ()> + Send) -> io::Result<()> {
            self.block_on(async {
                let _no_task = self.running.write().await;
                last.await;
            })
        }
    }

    impl Drop for TokioExecutor {
        fn drop(&mut self) {
            let Some(runtime) = self.owned_runtime.take() else {
                return;
            };
            // Dropping a runtime waits for the blocking tasks that it still runs. A thread
            // that is running async code may not wait, and tokio panics if a runtime is
            // dropped on one. There, the runtime is shut down without the wait
            if Handle::try_current().is_ok() {
                runtime.shutdown_background();
            }
        }
    }
}

/// Runs a future on the thread that asks for it, which waits for it: how a method runs on
/// the session threads
mod session_thread {
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;
    use std::thread;
    use std::thread::Thread;

    /// Wakes the thread that runs a future
    struct Sleeper {
        thread: Thread,
        /// Whether the future was woken since it was last polled. The thread goes by this,
        /// and not by `unpark` alone, which other code on the thread may use too
        woken: AtomicBool,
    }

    impl Wake for Sleeper {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.woken.store(true, Ordering::Release);
            self.thread.unpark();
        }
    }

    /// Runs `future` on this thread, which sleeps while the future waits
    pub(super) fn run<O>(future: impl Future<Output = O>) -> O {
        let sleeper = Arc::new(Sleeper {
            thread: thread::current(),
            woken: AtomicBool::new(false),
        });
        let waker = Waker::from(sleeper.clone());
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return output;
            }
            // A wake that came while the future was polled is not slept through
            while !sleeper.woken.swap(false, Ordering::Acquire) {
                thread::park();
            }
        }
    }
}

#[cfg(feature = "tokio")]
use tokio_executor::TokioExecutor;

/// What runs the methods of a filesystem, as its adapter was created to
#[derive(Debug)]
enum Executor {
    /// Each method on the session thread that read its request, which waits for it
    SessionThread,
    /// Each method as a task of a tokio runtime
    #[cfg(feature = "tokio")]
    Tokio(TokioExecutor),
}

impl Executor {
    /// What an interrupt is answered when no handler has recorded its request
    fn unrecorded(&self) -> Result<()> {
        match self {
            // That the session is to pass it on again a little later. A handler returns only
            // once its method has, so that the session's own pass after the handler would
            // come too late
            Self::SessionThread => Err(Errno::EAGAIN),
            // The handler of a request returns once it has recorded the request and started
            // its task. The session passes the interrupt on again then, when it finds the
            // request
            #[cfg(feature = "tokio")]
            Self::Tokio(_) => Ok(()),
        }
    }

    /// Runs `method`, and on the session thread returns once it has completed
    fn spawn(&self, method: impl Future<Output = ()> + Send + 'static) {
        match self {
            Self::SessionThread => session_thread::run(method),
            #[cfg(feature = "tokio")]
            Self::Tokio(tokio) => tokio.spawn(method),
        }
    }

    /// Runs `future` and waits for it
    fn block_on<O: Send>(&self, future: impl Future<Output = O> + Send) -> io::Result<O> {
        match self {
            Self::SessionThread => Ok(session_thread::run(future)),
            #[cfg(feature = "tokio")]
            Self::Tokio(tokio) => tokio.block_on(future),
        }
    }

    /// Runs `last` once every method that `spawn` started has completed, and waits for it
    fn finish(&self, last: impl Future<Output = ()> + Send) -> io::Result<()> {
        match self {
            // As each `spawn` returned once its method had
            Self::SessionThread => self.block_on(last),
            #[cfg(feature = "tokio")]
            Self::Tokio(tokio) => tokio.finish(last),
        }
    }
}

/// Serves an [`AsyncFilesystem`] as a [`Filesystem`], which is what a session is given.
///
/// How it runs the methods of the filesystem is chosen by the function that creates it:
/// [`on_session_threads()`](Self::on_session_threads) runs them on the session threads, and
/// `with_own_runtime()` and `with_runtime()` on a tokio runtime. The last two only exist with
/// the `tokio` feature of fuser. The feature changes nothing else, so an adapter runs its
/// methods the same way whichever crates of a build turn it on.
///
/// # On the session threads
///
/// Each method runs on the session thread that read its request. That thread sleeps while
/// the method waits, and reads its next request once the method has returned.
///
/// A session has one thread unless [`Config::n_threads`](crate::Config::n_threads) asks
/// for more, so by default the requests are handled one at a time. With more threads, as
/// many requests are handled at once as there are threads.
///
/// A method that waits for another request to be handled, as a wait for a lock waits for
/// the request that releases it, holds its thread meanwhile. Once every session thread
/// waits, no request is read, not even the one waited for, and the filesystem hangs for
/// good: its session does not end even when it is unmounted by force.
///
/// A request is [interrupted](AsyncFilesystem#interrupted-requests) only if another session
/// thread is free to read the interrupt. With one thread, no request is interrupted.
///
/// A session that ends waits for the methods that still run. A method that waits for
/// something that never comes keeps the session from ending.
///
/// No async runtime is running. A method can await whatever needs none, such as the locks
/// and the channels of an async library. A future that needs a runtime to drive it, such as
/// a timer or a socket of tokio, does not work in a method, unless the filesystem starts
/// that runtime itself and spawns the future on it.
///
/// # On a tokio runtime
///
/// Each method runs as a task of a tokio runtime. A method that waits holds up no other
/// request, however many threads the session has. When the session ends, the methods that
/// still run are interrupted, and waited for: see [`AsyncFilesystem::destroy`].
///
/// `with_own_runtime()` starts a runtime for the filesystem alone. Use it in a program that
/// has no other async code.
///
/// `with_runtime()` runs the filesystem on a runtime that the program already has. Use it in
/// a program that runs tokio anyway. The methods of the filesystem then run on the same
/// runtime as the rest of the program, and can use the connections, the tasks and the
/// timers that belong to it.
#[derive(Debug)]
pub struct AsyncAdapter<T: AsyncFilesystem> {
    inner: Arc<T>,
    /// Runs the methods
    executor: Executor,
    /// The requests whose methods are running, but for forgets and releases
    interruptible: Arc<Interruptible>,
}

impl<T: AsyncFilesystem> AsyncAdapter<T> {
    /// Serves `inner`, whose methods run on the session threads, with no async runtime: see
    /// [`AsyncAdapter`].
    pub fn on_session_threads(inner: T) -> Self {
        Self::on(inner, Executor::SessionThread)
    }

    /// Serves `inner`, whose methods run as tasks of a runtime of the adapter's own: a
    /// multi-thread tokio runtime, with every driver that tokio is built with enabled, as by
    /// `Builder::enable_all`. The runtime is shut down when the adapter is dropped.
    ///
    /// Only with the `tokio` feature of fuser.
    ///
    /// # Panics
    ///
    /// If the runtime cannot be started.
    #[cfg(feature = "tokio")]
    pub fn with_own_runtime(inner: T) -> Self {
        Self::on(inner, Executor::Tokio(TokioExecutor::new()))
    }

    /// Serves `inner`, whose methods run as tasks of `runtime`, a runtime of the caller's. In
    /// async code, `Handle::current()` is the runtime that the code is running on.
    ///
    /// Only with the `tokio` feature of fuser.
    ///
    /// The runtime has to run for as long as the filesystem is mounted. A request that
    /// arrives after the runtime was shut down is answered with `EIO`.
    ///
    /// # Blocking
    ///
    /// The functions that create, run and end a session are not async. Each blocks its
    /// thread until it is done, and waits for the runtime meanwhile: creating a session
    /// waits for [`init()`](AsyncFilesystem::init), and ending one waits for
    /// [`destroy()`](AsyncFilesystem::destroy) and for the requests that still run.
    ///
    /// In async code, call them as any function that blocks: on a thread that the runtime
    /// can spare, such as one of `spawn_blocking`. On the only thread of a current-thread
    /// runtime, what they wait for would never run.
    #[cfg(feature = "tokio")]
    pub fn with_runtime(inner: T, runtime: Handle) -> Self {
        Self::on(inner, Executor::Tokio(TokioExecutor::on(runtime)))
    }

    fn on(inner: T, executor: Executor) -> Self {
        Self {
            inner: Arc::new(inner),
            executor,
            interruptible: Arc::default(),
        }
    }

    /// Runs `method`, which answers a request or takes in a forget
    fn spawn(&self, method: impl Future<Output = ()> + Send + 'static) {
        self.executor.spawn(method);
    }

    /// The context of `req`, which can be interrupted from now on: before its handler
    /// returns, so that an interrupt read sooner, which is passed on again then, finds it
    fn interruptible(&self, req: &Request) -> (RequestContext, InterruptibleRequest) {
        let context = RequestContext::of(req);
        let request = InterruptibleRequest {
            interruptible: self.interruptible.clone(),
            request_id: context.request_id,
        };
        self.interruptible
            .lock()
            .insert(context.request_id, context.interrupt.clone());
        (context, request)
    }
}

impl<T: AsyncFilesystem + Send + Sync + 'static> Filesystem for AsyncAdapter<T> {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        self.executor.block_on(self.inner.init(config))?
    }

    fn destroy(&self) {
        // The filesystem is unmounted, so that no process waits for the requests that still
        // run: they are interrupted, which ends what of their methods is interruptible. No
        // request is passed on once this is called, nor an interrupt. On the session threads
        // none still runs, as the session has waited for every handler, and a handler returns
        // once its method has
        for interrupt in self.interruptible.lock().values() {
            interrupt.interrupt();
        }
        // Once every method has returned
        let destroyed = self.executor.finish(self.inner.destroy());
        if let Err(error) = destroyed {
            error!("Failed to run destroy(): {error}");
        }
    }

    fn interrupt(&self, _req: &Request, request_id: RequestId) -> Result<()> {
        let interrupt = self.interruptible.lock().get(&request_id).cloned();
        match interrupt {
            Some(interrupt) => {
                interrupt.interrupt();
                Ok(())
            }
            // One that is not found cannot be interrupted, or is yet to be recorded by its
            // handler: see `interruptible`
            None => self.executor.unrecorded(),
        }
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            let lookup = inner.lookup(&context, parent, &name);
            reply_entry(reply, request.run(lookup).await);
        });
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        let inner = self.inner.clone();
        self.spawn(async move {
            inner.forget(&[Forget::new(ino, nlookup)]).await;
        });
    }

    fn batch_forget(&self, _req: &Request, nodes: &[Forget]) {
        // The request's buffer is reused once this returns
        let forgets = nodes.to_vec();
        let inner = self.inner.clone();
        self.spawn(async move {
            inner.forget(&forgets).await;
        });
    }

    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.getattr(&context, ino, fh)).await {
                Ok(AttrResponse { ttl, attr }) => reply.attr(&ttl, &attr),
                Err(e) => reply.error(e),
            }
        });
    }

    fn statx(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: Option<FileHandle>,
        // The kernel has no sync hints to pass on, and sends none
        _flags: u32,
        mask: StatxMask,
        reply: ReplyStatx,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.statx(&context, ino, fh, mask)).await {
                Ok(StatxResponse { ttl, attr }) => reply.statx(&ttl, &attr),
                Err(e) => reply.error(e),
            }
        });
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        crtime: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let (context, request) = self.interruptible(req);
        let changes = SetAttr {
            mode: mode.map(permissions),
            uid,
            gid,
            size,
            atime,
            mtime,
            ctime,
            crtime,
            chgtime,
            bkuptime,
            flags,
        };
        let inner = self.inner.clone();
        self.spawn(async move {
            let setattr = inner.setattr(&context, ino, changes, fh, kill_suid_gid);
            match request.run(setattr).await {
                Ok(AttrResponse { ttl, attr }) => reply.attr(&ttl, &attr),
                Err(e) => reply.error(e),
            }
        });
    }

    fn readlink(&self, req: &Request, ino: INodeNo, reply: ReplyData) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.readlink(&context, ino)).await {
                Ok(target) => reply.data(target.as_os_str().as_bytes()),
                Err(e) => reply.error(e),
            }
        });
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        owner: Owner,
        security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let Some(kind) = file_type(mode) else {
            return reply.error(Errno::EINVAL);
        };
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let (mode, umask) = (permissions(mode), permissions(umask));
        let labels = Labels::of(security_contexts);
        let inner = self.inner.clone();
        self.spawn(async move {
            let contexts = labels.contexts();
            let mknod = inner.mknod(
                &context, parent, &name, kind, mode, umask, rdev, owner, &contexts,
            );
            reply_entry(reply, request.run(mknod).await);
        });
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: Owner,
        security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let (mode, umask) = (permissions(mode), permissions(umask));
        let labels = Labels::of(security_contexts);
        let inner = self.inner.clone();
        self.spawn(async move {
            let contexts = labels.contexts();
            let mkdir = inner.mkdir(&context, parent, &name, mode, umask, owner, &contexts);
            reply_entry(reply, request.run(mkdir).await);
        });
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
        security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let (context, request) = self.interruptible(req);
        let link_name = link_name.to_os_string();
        let target = target.to_path_buf();
        let labels = Labels::of(security_contexts);
        let inner = self.inner.clone();
        self.spawn(async move {
            let contexts = labels.contexts();
            let symlink = inner.symlink(&context, parent, &link_name, &target, owner, &contexts);
            reply_entry(reply, request.run(symlink).await);
        });
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        kill_suid_gid: bool,
        owner: Owner,
        security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let (mut context, request) = self.interruptible(req);
        context.channel = Some(reply.channel().clone());
        let name = name.to_os_string();
        let (mode, umask) = (permissions(mode), permissions(umask));
        let flags = OpenFlags(flags);
        let labels = Labels::of(security_contexts);
        let inner = self.inner.clone();
        self.spawn(async move {
            let contexts = labels.contexts();
            let create = inner.create(
                &context,
                parent,
                &name,
                mode,
                umask,
                flags,
                kill_suid_gid,
                owner,
                &contexts,
            );
            reply_created(reply, request.run(create).await);
        });
    }

    fn tmpfile(
        &self,
        req: &Request,
        parent: INodeNo,
        mode: u32,
        umask: u32,
        flags: i32,
        kill_suid_gid: bool,
        owner: Owner,
        security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let (mut context, request) = self.interruptible(req);
        context.channel = Some(reply.channel().clone());
        let (mode, umask) = (permissions(mode), permissions(umask));
        let flags = OpenFlags(flags);
        let labels = Labels::of(security_contexts);
        let inner = self.inner.clone();
        self.spawn(async move {
            let contexts = labels.contexts();
            let tmpfile = inner.tmpfile(
                &context,
                parent,
                mode,
                umask,
                flags,
                kill_suid_gid,
                owner,
                &contexts,
            );
            reply_created(reply, request.run(tmpfile).await);
        });
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.unlink(&context, parent, &name)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.rmdir(&context, parent, &name)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        new_parent: INodeNo,
        new_name: &OsStr,
        flags: RenameFlags,
        owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let new_name = new_name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            let rename = inner.rename(&context, parent, &name, new_parent, &new_name, flags, owner);
            match request.run(rename).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn link(
        &self,
        req: &Request,
        ino: INodeNo,
        new_parent: INodeNo,
        new_name: &OsStr,
        reply: ReplyEntry,
    ) {
        let (context, request) = self.interruptible(req);
        let new_name = new_name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            let link = inner.link(&context, ino, new_parent, &new_name);
            reply_entry(reply, request.run(link).await);
        });
    }

    fn open(
        &self,
        req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let (mut context, request) = self.interruptible(req);
        context.channel = Some(reply.channel().clone());
        let inner = self.inner.clone();
        self.spawn(async move {
            let open = inner.open(&context, ino, flags, kill_suid_gid);
            reply_opened(reply, request.run(open).await);
        });
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        flush: bool,
        reply: ReplyEmpty,
    ) {
        let inner = self.inner.clone();
        self.spawn(async move {
            match inner.release(ino, fh, flags, lock_owner, flush).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let read = inner.read(&context, ino, fh, offset, size, flags, lock_owner);
            match request.run(read).await {
                Ok(response) => {
                    // The kernel refuses a reply that holds more than it asked for
                    let data = response.data();
                    reply.data(&data[..data.len().min(size as usize)]);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let (context, request) = self.interruptible(req);
        // The request's buffer is read into again once this returns
        let data = WriteData::copy_of(data);
        let inner = self.inner.clone();
        self.spawn(async move {
            let write = inner.write(
                &context,
                ino,
                fh,
                offset,
                data,
                write_flags,
                flags,
                lock_owner,
            );
            match request.run(write).await {
                Ok(written) => reply.written(written),
                Err(e) => reply.error(e),
            }
        });
    }

    fn flush(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        let (mut context, request) = self.interruptible(req);
        // Never interrupted, though its interrupt is taken in as any other: the kernel sends
        // no second flush, and it interrupts at once each flush of a process that is killed,
        // which closes its files as it dies
        context.interrupt = Arc::default();
        let inner = self.inner.clone();
        self.spawn(async move {
            let flush = inner.flush(&context, ino, fh, lock_owner);
            match request.run(flush).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn fsync(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let fsync = inner.fsync(&context, ino, fh, datasync);
            match request.run(fsync).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn getlk(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        // Always 0: the request is not made on behalf of a process that holds a lock
        _pid: u32,
        reply: ReplyLock,
    ) {
        let Some(lock_type) = parse_lock_type(typ) else {
            return reply.error(Errno::EINVAL);
        };
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let getlk = inner.getlk(&context, ino, fh, lock_owner, start, end, lock_type);
            match request.run(getlk).await {
                Ok(Some(held)) => {
                    reply.locked(
                        held.start,
                        held.end,
                        raw_lock_type(held.lock_type),
                        held.pid,
                    );
                }
                // As `fcntl(2)` answers: only the type is changed, to say that nothing
                // conflicts
                Ok(None) => reply.locked(start, end, raw_lock_type(LockType::Unlock), 0),
                Err(e) => reply.error(e),
            }
        });
    }

    fn setlk(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        typ: i32,
        pid: u32,
        sleep: bool,
        reply: ReplyEmpty,
    ) {
        let Some(lock_type) = parse_lock_type(typ) else {
            return reply.error(Errno::EINVAL);
        };
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        // The kernel says whether the caller waits for the lock, and the filesystem is told
        // the opposite
        let non_blocking = !sleep;
        self.spawn(async move {
            let setlk = inner.setlk(
                &context,
                ino,
                fh,
                lock_owner,
                start,
                end,
                lock_type,
                pid,
                non_blocking,
            );
            match request.run(setlk).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn flock(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        lock_owner: LockOwner,
        typ: i32,
        pid: u32,
        sleep: bool,
        reply: ReplyEmpty,
    ) {
        let Some(lock_type) = parse_lock_type(typ) else {
            return reply.error(Errno::EINVAL);
        };
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        let non_blocking = !sleep;
        self.spawn(async move {
            let flock = inner.flock(&context, ino, fh, lock_owner, lock_type, pid, non_blocking);
            match request.run(flock).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn readdir(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        reply: ReplyDirectory,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let (reply, entries) = reply.into_parts();
            let builder = DirEntListBuilder { entries };
            let readdir = inner.readdir(&context, ino, fh, offset, builder);
            match request.run(readdir).await {
                Ok(list) => reply.send_ll(&ResponseData::from(list.0)),
                Err(e) => reply.error(e),
            }
        });
    }

    fn readdirplus(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        reply: ReplyDirectoryPlus,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let (reply, entries) = reply.into_parts();
            let builder = DirEntPlusListBuilder { entries };
            let readdirplus = inner.readdirplus(&context, ino, fh, offset, builder);
            match request.run(readdirplus).await {
                Ok(list) => reply.send_ll(&ResponseData::from(list.0)),
                Err(e) => reply.error(e),
            }
        });
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let opendir = inner.opendir(&context, ino, flags);
            reply_opened(reply, request.run(opendir).await);
        });
    }

    fn releasedir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        let inner = self.inner.clone();
        self.spawn(async move {
            match inner.releasedir(ino, fh, flags).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn fsyncdir(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let fsyncdir = inner.fsyncdir(&context, ino, fh, datasync);
            match request.run(fsyncdir).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn statfs(&self, req: &Request, ino: INodeNo, reply: ReplyStatfs) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.statfs(&context, ino)).await {
                Ok(StatfsResponse {
                    blocks,
                    bfree,
                    bavail,
                    files,
                    ffree,
                    bsize,
                    namelen,
                    frsize,
                }) => reply.statfs(blocks, bfree, bavail, files, ffree, bsize, namelen, frsize),
                Err(e) => reply.error(e),
            }
        });
    }

    fn syncfs(&self, req: &Request, ino: INodeNo, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.syncfs(&context, ino)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn access(&self, req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.access(&context, ino, mask)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn setxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        position: u32,
        kill_sgid: bool,
        reply: ReplyEmpty,
    ) {
        // Only macOS sends a position, to write its resource fork in parts
        if position != 0 {
            reply.error(Errno::EINVAL);
            return;
        }
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let value = value.to_vec();
        let flags = XattrFlags::from_bits_retain(flags);
        let inner = self.inner.clone();
        self.spawn(async move {
            let setxattr = inner.setxattr(&context, ino, &name, &value, flags, kill_sgid);
            match request.run(setxattr).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn getxattr(&self, req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.getxattr(&context, ino, &name)).await {
                Ok(value) => reply_xattr(reply, size, &value),
                Err(e) => reply.error(e),
            }
        });
    }

    fn listxattr(&self, req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.listxattr(&context, ino)).await {
                Ok(names) => {
                    // The kernel's list is of the names, each ended by a NUL
                    let mut list = Vec::new();
                    for name in &names {
                        list.extend_from_slice(name.as_bytes());
                        list.push(0);
                    }
                    reply_xattr(reply, size, &list);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn removexattr(&self, req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.removexattr(&context, ino, &name)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn fallocate(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        let (context, request) = self.interruptible(req);
        let mode = FallocateFlags::from_bits_retain(mode);
        let inner = self.inner.clone();
        self.spawn(async move {
            let fallocate = inner.fallocate(&context, ino, fh, offset, length, mode);
            match request.run(fallocate).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn lseek(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: i64,
        whence: i32,
        reply: ReplyLseek,
    ) {
        // As the kernel answers a whence that it does not know
        let Some(whence) = seek_whence(whence) else {
            return reply.error(Errno::EINVAL);
        };
        // There is neither data nor a hole before the start of a file
        let Ok(offset) = u64::try_from(offset) else {
            return reply.error(Errno::ENXIO);
        };
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let lseek = inner.lseek(&context, ino, fh, offset, whence);
            match request.run(lseek).await.map(i64::try_from) {
                Ok(Ok(offset)) => reply.offset(offset),
                Ok(Err(_)) => reply.error(Errno::EOVERFLOW),
                Err(e) => reply.error(e),
            }
        });
    }

    fn copy_file_range(
        &self,
        req: &Request,
        ino_in: INodeNo,
        fh_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        fh_out: FileHandle,
        offset_out: u64,
        len: u64,
        flags: CopyFileRangeFlags,
        reply: ReplyCopyFileRange,
    ) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            let copy = inner.copy_file_range(
                &context, ino_in, fh_in, offset_in, ino_out, fh_out, offset_out, len, flags,
            );
            match request.run(copy).await {
                Ok(copied) => reply.copied(copied),
                Err(e) => reply.error(e),
            }
        });
    }

    fn poll(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        ph: PollNotifier,
        events: PollEvents,
        flags: PollFlags,
        reply: ReplyPoll,
    ) {
        let (context, request) = self.interruptible(req);
        // The kernel wants to be notified only if something waits for the file
        let waited_for = flags.contains(PollFlags::FUSE_POLL_SCHEDULE_NOTIFY);
        let notifier = waited_for.then_some(ph);
        let inner = self.inner.clone();
        self.spawn(async move {
            let poll = inner.poll(&context, ino, fh, events, notifier);
            match request.run(poll).await {
                Ok(ready) => reply.poll(ready),
                Err(e) => reply.error(e),
            }
        });
    }

    fn ioctl(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        flags: IoctlFlags,
        cmd: u32,
        in_data: &[u8],
        out_size: u32,
        reply: ReplyIoctl,
    ) {
        let (context, request) = self.interruptible(req);
        let in_data = in_data.to_vec();
        let inner = self.inner.clone();
        self.spawn(async move {
            let ioctl = inner.ioctl(&context, ino, fh, flags, cmd, &in_data, out_size);
            match request.run(ioctl).await {
                Ok(done) => reply.ioctl(done.result, &done.data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn bmap(&self, req: &Request, ino: INodeNo, blocksize: u32, idx: u64, reply: ReplyBmap) {
        let (context, request) = self.interruptible(req);
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.bmap(&context, ino, blocksize, idx)).await {
                Ok(block) => reply.bmap(block),
                Err(e) => reply.error(e),
            }
        });
    }

    #[cfg(target_os = "macos")]
    fn setvolname(&self, req: &Request, name: &OsStr, reply: ReplyEmpty) {
        let (context, request) = self.interruptible(req);
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.spawn(async move {
            match request.run(inner.setvolname(&context, &name)).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }
}

/// A filesystem whose methods are `async`. An [`AsyncAdapter`] serves one as a
/// [`Filesystem`], which is what a session is given.
///
/// Every method has a default, so that a filesystem implements only those it needs. It
/// implements one as an `async fn` of the same arguments, whose future must be `Send`, as
/// its [`AsyncAdapter`] may run it on the threads of a runtime:
///
/// ```
/// # use fuser::asynchronous::{AsyncFilesystem, AttrResponse, RequestContext, Result};
/// # use fuser::{Errno, FileHandle, INodeNo};
/// struct Empty;
///
/// impl AsyncFilesystem for Empty {
///     async fn getattr(
///         &self,
///         _context: &RequestContext,
///         _ino: INodeNo,
///         _file_handle: Option<FileHandle>,
///     ) -> Result<AttrResponse> {
///         Err(Errno::ENOENT)
///     }
/// }
/// ```
///
/// # Interrupted requests
///
/// The kernel interrupts a request when the process waiting for it is signalled, as by Ctrl-C
/// or `kill`. A method is never dropped for it: it goes on, and answers the request as usual.
/// This is how a local filesystem such as ext4 behaves, where a signal does not cut short a
/// `stat(2)` or a read of a file.
///
/// While a method runs, the process waiting for its request cannot be ended, not even by
/// `SIGKILL`: the kernel waits for the answer. So a part of a method that may wait long, such
/// as a wait for a lock, or for a server that may not answer, should run within
/// [`RequestContext::interruptible`]. That part is dropped when the request is interrupted,
/// and returns `EINTR`, which the method can answer with:
///
/// ```
/// use fuser::asynchronous::{AsyncFilesystem, ReadResponse, RequestContext, Result};
/// use fuser::{FileHandle, INodeNo, LockOwner, OpenFlags};
///
/// struct Remote;
///
/// impl Remote {
///     /// Asks a server for `size` bytes of the file `ino` from `offset` on
///     async fn fetch(&self, ino: INodeNo, offset: u64, size: u32) -> Vec<u8> {
///         // ...
///         # Vec::new()
///     }
/// }
///
/// impl AsyncFilesystem for Remote {
///     async fn read(
///         &self,
///         context: &RequestContext,
///         ino: INodeNo,
///         _file_handle: FileHandle,
///         offset: u64,
///         size: u32,
///         _flags: OpenFlags,
///         _lock_owner: Option<LockOwner>,
///     ) -> Result<ReadResponse> {
///         let bytes = context.interruptible(self.fetch(ino, offset, size)).await?;
///         Ok(ReadResponse::new(bytes))
///     }
/// }
/// ```
///
/// The system call of an interrupted process then fails with `EINTR`, if the signal did not
/// end the process. It fails even where the process asked for system calls to be restarted
/// after a signal, with `SA_RESTART`. A wait for a lock is the exception, which the kernel
/// restarts itself.
///
/// The kernel does not tell which signal it was. Any signal that the process handles
/// interrupts its request, and so does one that ends the process. One that it ignores does
/// not. On FreeBSD only `SIGKILL` interrupts a request, unless the filesystem is mounted with
/// the `intr` option.
///
/// [`forget`](Self::forget), [`flush`](Self::flush), [`release`](Self::release) and
/// [`releasedir`](Self::releasedir) are never interrupted, as the kernel asks for each only
/// once.
///
/// Where the methods run [on the session threads](AsyncAdapter::on_session_threads), a
/// request is interrupted only if another session thread is free to read the interrupt.
#[allow(clippy::too_many_arguments)]
pub trait AsyncFilesystem: Send + Sync + 'static {
    /// Initialize the filesystem, before any other method is called.
    ///
    /// `config` says what the kernel offers, and is where to ask for capabilities and to set
    /// the limits of the connection. An error fails the mount, and is returned to whoever
    /// was mounting it, as from [`Session::new`](crate::Session::new). There is no
    /// [`RequestContext`], because the kernel names no caller for it.
    ///
    /// The default does nothing.
    fn init(&self, _config: &mut KernelConfig) -> impl Future<Output = io::Result<()>> + Send {
        async move { Ok(()) }
    }

    /// Clean up the filesystem, once it is unmounted or its session ends. Called exactly
    /// once, when [`Filesystem::destroy`] is.
    ///
    /// No other method runs while it does or after it. Requests that are still running by
    /// then are [interrupted](Self#interrupted-requests), which ends what their methods run
    /// within [`RequestContext::interruptible`], and this is called once their methods have
    /// returned. A method that waits for something that never comes, outside of
    /// `interruptible()`, keeps this from being called. Tasks that the filesystem spawned
    /// itself are its own to stop, for which this is the place. It must not access the
    /// mountpoint, which is being unmounted.
    ///
    /// Where the methods run [on the session threads](AsyncAdapter::on_session_threads), no
    /// request is still running by then, and none is interrupted: the session waits for each
    /// method to return first.
    ///
    /// The default does nothing.
    fn destroy(&self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Look up a directory entry by name and get its attributes.
    ///
    /// The default answers `ENOSYS`.
    fn lookup(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
    ) -> impl Future<Output = Result<EntryResponse>> + Send {
        async move {
            warn!("[Not Implemented] lookup(parent: {parent:#x?}, name {name:?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Give back lookups of inodes.
    ///
    /// Each successful [`lookup`](Self::lookup) adds one to the kernel's count of lookups of
    /// that inode, as does each entry that a method which makes one answers with, and the
    /// kernel may use the inode until it has given all of them back. Each
    /// of `forgets` gives back [`nlookup`](Forget::nlookup) lookups of one inode. A filesystem
    /// that frees inodes subtracts that from its own count, and can free the inode once the
    /// count reaches zero. Subtract rather than free outright: a forget and a lookup of the
    /// same inode can run in either order.
    ///
    /// The kernel forgets inodes one at a time or several at once. Both arrive here, the
    /// former as a slice of one. There is no reply, and no [`RequestContext`], because the
    /// kernel names no caller for a forget. Not every inode is forgotten on unmount.
    ///
    /// The default does nothing, which suits a filesystem that never frees inodes.
    fn forget(&self, _forgets: &[Forget]) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Get file attributes. `file_handle` is set when they are asked of an open file, as by
    /// `fstat(2)`.
    ///
    /// The default answers `ENOSYS`.
    fn getattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: Option<FileHandle>,
    ) -> impl Future<Output = Result<AttrResponse>> + Send {
        async move {
            warn!("[Not Implemented] getattr(ino: {ino:#x?}, fh: {file_handle:#x?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Get the attributes of a file for `statx(2)`. They are the attributes that
    /// [`getattr`](Self::getattr) reports, plus the time the file was created: see
    /// [`StatxAttr`]. No other method can report a creation time, except on macOS, where
    /// `getattr` can.
    ///
    /// The kernel calls this only for a `statx(2)` that asks for the creation time. It
    /// answers every other `statx(2)` from [`getattr`](Self::getattr).
    ///
    /// `mask` says which attributes the caller asked for. It is fine to respond with more
    /// than that: the response says which ones it holds.
    ///
    /// `file_handle` is the handle of an open file, if the kernel sent one. Linux 6.18 does
    /// not send one, even for a `statx(2)` of an open file.
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking, and answers every
    /// `statx(2)` from [`getattr`](Self::getattr), without a creation time.
    fn statx(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: Option<FileHandle>,
        mask: StatxMask,
    ) -> impl Future<Output = Result<StatxResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] statx(ino: {ino:#x?}, fh: {file_handle:#x?}, \
                mask: {mask:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Change attributes of a file, and respond with all of its attributes as they then
    /// are, as [`getattr`](Self::getattr) does.
    ///
    /// `changes` has a value for each attribute to change, and for no other: see
    /// [`SetAttr`]. `file_handle` is the open file that the change was asked of, where the
    /// kernel names one, as it does for `ftruncate(2)`. `kill_suid_gid` asks for the suid
    /// and sgid bits of the file to be cleared as well, as [`Filesystem::setattr`]
    /// describes.
    ///
    /// The default answers `ENOSYS`.
    fn setattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        changes: SetAttr,
        file_handle: Option<FileHandle>,
        kill_suid_gid: bool,
    ) -> impl Future<Output = Result<AttrResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] setattr(ino: {ino:#x?}, changes: {changes:?}, \
                fh: {file_handle:?}, kill_suid_gid: {kill_suid_gid})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Read the target of a symbolic link.
    ///
    /// The default answers `ENOSYS`.
    fn readlink(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
    ) -> impl Future<Output = Result<PathBuf>> + Send {
        async move {
            warn!("[Not Implemented] readlink(ino: {ino:#x?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Make a file that is neither a directory nor a symbolic link: a regular file, a fifo,
    /// a socket or a device, whichever `kind` says, and for a device the one that `rdev`
    /// numbers. A request for a type of file that there is none of is answered `EINVAL`
    /// without this being called.
    ///
    /// `mode` is the permissions of the file. The kernel has taken the caller's `umask` out
    /// of it already, unless [`FUSE_DONT_MASK`](crate::InitFlags::FUSE_DONT_MASK) was
    /// negotiated. `owner` is who the file is to belong to, which is not always the caller:
    /// see [`Owner`]. `security_contexts` are the labels it is to have, as extended
    /// attributes: see [`SecurityContext`]. The entry answered counts as a
    /// [`lookup`](Self::lookup) of the inode, to be given back by a [`forget`](Self::forget).
    ///
    /// The default answers `ENOSYS`.
    fn mknod(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: Mode,
        umask: Mode,
        rdev: u32,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
    ) -> impl Future<Output = Result<EntryResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] mknod(parent: {parent:#x?}, name: {name:?}, kind: {kind:?}, \
                mode: {mode:#o}, umask: {umask:#o}, rdev: {rdev})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Make a directory. `mode`, `umask`, `owner` and `security_contexts` are as for
    /// [`mknod`](Self::mknod), and the entry answered counts as its does.
    ///
    /// The default answers `ENOSYS`.
    fn mkdir(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
    ) -> impl Future<Output = Result<EntryResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] mkdir(parent: {parent:#x?}, name: {name:?}, \
                mode: {mode:#o}, umask: {umask:#o})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Make a symbolic link named `link_name` that leads to `target`, which is kept as it
    /// is given and need not exist. `owner` and `security_contexts` are as for
    /// [`mknod`](Self::mknod), and the entry answered counts as its does.
    ///
    /// The default answers `EPERM`, which is what `symlink(2)` fails with on a filesystem
    /// that has no symbolic links.
    fn symlink(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
    ) -> impl Future<Output = Result<EntryResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] symlink(parent: {parent:#x?}, link_name: {link_name:?}, \
                target: {target:?})"
            );
            Err(Errno::EPERM)
        }
    }

    /// Make a regular file and open it, in one step. The response is its entry, as from
    /// [`mknod`](Self::mknod), and its open file, as from [`open`](Self::open), which is
    /// released by a [`release`](Self::release) in time.
    ///
    /// `flags` are those of the `open(2)` that led here, and `kill_suid_gid` is as
    /// [`Filesystem::create`] describes. `mode`, `umask`, `owner` and `security_contexts` are
    /// as for [`mknod`](Self::mknod).
    ///
    /// The default answers `ENOSYS`, after which the kernel makes each file with
    /// [`mknod`](Self::mknod) and then opens it with [`open`](Self::open), without asking
    /// again.
    fn create(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        flags: OpenFlags,
        kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
    ) -> impl Future<Output = Result<(EntryResponse, OpenResponse)>> + Send {
        async move {
            warn!(
                "[Not Implemented] create(parent: {parent:#x?}, name: {name:?}, mode: {mode:#o}, \
                umask: {umask:#o}, flags: {flags:#x?}, kill_suid_gid: {kill_suid_gid})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Create a regular file that has no name, and open it, for an `open(2)` with
    /// `O_TMPFILE`.
    ///
    /// The arguments are those of [`create`](Self::create), without a name, and the
    /// response is the same: the entry of the new file, and the open file.
    ///
    /// The new file is not an entry of any directory. `parent` is the directory that was
    /// opened to make it. A later `linkat(2)` can give the file a name, which calls
    /// [`link`](Self::link). A file that is never given a name is to be deleted once it is
    /// closed, like a file that was unlinked while it was open.
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking, and fails every `open(2)`
    /// with `O_TMPFILE` on the filesystem with `EOPNOTSUPP`.
    fn tmpfile(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        mode: Mode,
        umask: Mode,
        flags: OpenFlags,
        kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
    ) -> impl Future<Output = Result<(EntryResponse, OpenResponse)>> + Send {
        async move {
            warn!(
                "[Not Implemented] tmpfile(parent: {parent:#x?}, mode: {mode:#o}, \
                umask: {umask:#o}, flags: {flags:#x?}, kill_suid_gid: {kill_suid_gid})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Remove the entry `name` of `parent`, which is of anything but a directory, as
    /// `unlink(2)` does. That it was the last name of its inode does not end the inode: the
    /// kernel may use it until it has forgotten it (see [`forget`](Self::forget)), as it
    /// does for a process that still has the file open.
    ///
    /// The default answers `ENOSYS`.
    fn unlink(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] unlink(parent: {parent:#x?}, name: {name:?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Remove the directory `name` of `parent`. One that is not empty is to be answered
    /// `ENOTEMPTY`. Its inode lives on as [`unlink`](Self::unlink) describes.
    ///
    /// The default answers `ENOSYS`.
    fn rmdir(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] rmdir(parent: {parent:#x?}, name: {name:?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Rename the entry `name` of `parent` to `new_name` of `new_parent`. Without flags it
    /// takes the place of an entry of that name, if there is one, as `rename(2)` has it.
    ///
    /// `flags` are those of `renameat2(2)` on Linux and of `renamex_np(2)` on macOS: answer
    /// `EINVAL` to one that is not handled. `owner` is set for `RENAME_WHITEOUT` alone, the
    /// one rename that makes an inode, and is who that is to belong to: see [`Owner`].
    ///
    /// The default answers `ENOSYS`. Answered to a rename with flags, that tells the kernel
    /// that none are handled: it fails that rename and each later one with flags itself,
    /// with `EINVAL`.
    fn rename(
        &self,
        _context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
        new_parent: INodeNo,
        new_name: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] rename(parent: {parent:#x?}, name: {name:?}, \
                new_parent: {new_parent:#x?}, new_name: {new_name:?}, flags: {flags})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Make a hard link: the entry `new_name` of `new_parent`, which leads to the inode
    /// `ino` as the entries it has already do. The response is that entry, with the
    /// attributes of the inode, and counts as a [`lookup`](Self::lookup) of it, to be given
    /// back by a [`forget`](Self::forget).
    ///
    /// The default answers `EPERM`, which is what `link(2)` fails with on a filesystem that
    /// has no hard links.
    fn link(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        new_parent: INodeNo,
        new_name: &OsStr,
    ) -> impl Future<Output = Result<EntryResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] link(ino: {ino:#x?}, new_parent: {new_parent:#x?}, \
                new_name: {new_name:?})"
            );
            Err(Errno::EPERM)
        }
    }

    /// Open a file.
    ///
    /// The handle in the response is given to every later request on the open file, up to
    /// its [`release`](Self::release). `flags` are those the file was opened with.
    /// `kill_suid_gid` asks for the file's suid and sgid bits to be cleared, as
    /// [`Filesystem::open`] describes, which also says what answering `ENOSYS` does.
    ///
    /// The default opens every file, with handle 0 and no flags.
    fn open(
        &self,
        _context: &RequestContext,
        _ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
    ) -> impl Future<Output = Result<OpenResponse>> + Send {
        async move { Ok(OpenResponse::new(FileHandle(0), FopenFlags::empty())) }
    }

    /// Release an open file, once nothing refers to it any more: every descriptor of it is
    /// closed and every mapping of it unmapped. Each [`open`](Self::open) is followed by
    /// exactly one release.
    ///
    /// `flags` are those the file was opened with. `lock_owner` is set when the open file's
    /// `flock(2)` locks are to be released with it, and `flush` when it is to be flushed.
    /// An error does not reach the `close(2)` or `munmap(2)` that led here. There is no
    /// [`RequestContext`], because the kernel names no caller for a release.
    ///
    /// The default does nothing.
    fn release(
        &self,
        _ino: INodeNo,
        _file_handle: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        async move { Ok(()) }
    }

    /// Read `size` bytes at `offset` of an open file. [`Filesystem::read`] says what a
    /// shorter read means. The response takes the bytes from wherever the filesystem has
    /// them: see [`ReadResponse::new`].
    ///
    /// A response may hold more than `size` bytes. Only the first `size` of them are sent
    /// to the kernel, which refuses a longer reply.
    ///
    /// The default answers `ENOSYS`.
    fn read(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
    ) -> impl Future<Output = Result<ReadResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] read(ino: {ino:#x?}, fh: {file_handle}, offset: {offset}, \
                size: {size}, flags: {flags:#x?}, lock_owner: {lock_owner:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Write `data` at `offset` of an open file, and respond with how many bytes of it were
    /// written: all of them, unless there is an error. [`Filesystem::write`] says when
    /// fewer may be. `data` derefs to the bytes, and is the filesystem's to keep beyond the
    /// call: see [`WriteData`].
    ///
    /// `write_flags` has [`FUSE_WRITE_CACHE`](WriteFlags::FUSE_WRITE_CACHE) for a write that
    /// the kernel makes from its page cache, some time after the `write(2)` that it is for:
    /// `context` and `file_handle` are then not always those of who wrote. `flags` are
    /// those of the open file, and `lock_owner` is set when the kernel names one.
    ///
    /// The default answers `ENOSYS`.
    fn write(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        data: WriteData,
        write_flags: WriteFlags,
        flags: OpenFlags,
        lock_owner: Option<LockOwner>,
    ) -> impl Future<Output = Result<u32>> + Send {
        async move {
            warn!(
                "[Not Implemented] write(ino: {ino:#x?}, fh: {file_handle}, offset: {offset}, \
                data.len(): {}, write_flags: {write_flags:#x?}, flags: {flags:#x?}, \
                lock_owner: {lock_owner:?})",
                data.len()
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Flush an open file, which the kernel asks for at each `close(2)` of a descriptor of
    /// it. As descriptors are duplicated, by `dup(2)` and `fork(2)`, one
    /// [`open`](Self::open) can be followed by several flushes, or by none.
    ///
    /// Nothing has to be written out for it, as it has for [`fsync`](Self::fsync). It is
    /// the place to report an error of earlier writes, which the `close(2)` then fails
    /// with, and for a filesystem with file locks to release those of `lock_owner`.
    ///
    /// A flush is never [interrupted](Self#interrupted-requests): within it,
    /// [`RequestContext::interruptible`] never ends early. The kernel asks for a flush only
    /// once, and a `close(2)` cannot be tried again. A process that is killed closes its
    /// files as it dies, and the kernel interrupts each of those flushes at once. If they
    /// were cut short, the locks of every killed process would stay held.
    ///
    /// The process dies only once its flushes have returned, so keep a flush short.
    ///
    /// The default answers `ENOSYS`, after which the kernel takes every flush to succeed,
    /// without asking again.
    fn flush(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        lock_owner: LockOwner,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] flush(ino: {ino:#x?}, fh: {file_handle}, \
                lock_owner: {lock_owner:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Write out what of an open file is not yet stored, as `fsync(2)` asks, and with
    /// `datasync` as `fdatasync(2)` does: then only its contents need be, and not what else
    /// there is to store of it.
    ///
    /// The default answers `ENOSYS`, after which the kernel takes every such request to
    /// succeed, without asking again.
    fn fsync(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        datasync: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] fsync(ino: {ino:#x?}, fh: {file_handle}, \
                datasync: {datasync})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Test whether a POSIX lock could be placed on a range of an open file, for `fcntl(2)`
    /// with `F_GETLK`. Nothing is locked by this.
    ///
    /// `start` and `end` are the first and the last byte of the range, and `lock_type` is
    /// the type of lock that the caller would like to place there. Respond with `None` if nothing
    /// prevents that lock, or with one of the locks that conflict with it. The locks that
    /// `lock_owner` holds itself never conflict.
    ///
    /// `lock_type` can also be [`LockType::Unlock`], which Linux sends for an `F_OFD_GETLK` that
    /// asks the opposite: whether `lock_owner` itself holds a lock on the range.
    ///
    /// The kernel calls this and [`setlk`](Self::setlk) only if [`init`](Self::init) asked
    /// for `InitFlags::FUSE_POSIX_LOCKS`. Without it the kernel keeps track of the locks
    /// itself, which is enough unless they must be seen beyond this machine, as on a
    /// network filesystem.
    ///
    /// The default answers `ENOSYS`, which is what the caller of `fcntl(2)` then gets. The
    /// kernel goes on asking, so a filesystem that asks for the locks has to implement both
    /// methods.
    fn getlk(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        lock_type: LockType,
    ) -> impl Future<Output = Result<Option<LockResponse>>> + Send {
        async move {
            warn!(
                "[Not Implemented] getlk(ino: {ino:#x?}, fh: {file_handle}, \
                lock_owner: {lock_owner:?}, start: {start}, end: {end}, \
                lock_type: {lock_type:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Take, change or release a POSIX lock on a range of an open file, for `fcntl(2)` with
    /// `F_SETLK` or `F_SETLKW`.
    ///
    /// `start` and `end` are the first and the last byte of the range. `end` is `i64::MAX`
    /// for a lock that reaches to the end of the file, however far the file grows.
    ///
    /// With a `lock_type` of [`LockType::Read`] or [`LockType::Write`], the range is locked for
    /// `lock_owner`. Whatever `lock_owner` already holds in the range is replaced, so its
    /// own locks never stand in the way. `pid` is the process that asks. With
    /// [`LockType::Unlock`], whatever `lock_owner` holds in the range is released, and `pid`
    /// is 0.
    ///
    /// If a lock of another owner conflicts, what to do depends on `non_blocking`. If it is
    /// true, answer `EAGAIN` at once. If it is false, wait until the lock can be taken.
    ///
    /// Wait within [`RequestContext::interruptible`], so that the caller can be interrupted,
    /// as it can on a local filesystem. When it is, answer `EINTR`, and do not grant the lock
    /// to that caller afterwards. After a signal that the caller handles with `SA_RESTART`,
    /// the kernel then asks for the lock again. A wait outside of `interruptible()` cannot be
    /// ended, not even by killing the caller.
    ///
    /// Where the methods run [on the session threads](AsyncAdapter::on_session_threads), a
    /// wait holds a session thread until another request releases the lock, and only a free
    /// session thread can read that request. With one session thread, as by default, neither
    /// that request nor an interrupt is ever read: the wait never ends, and the filesystem
    /// hangs for good. There, wait only with session threads to spare, or run the methods on
    /// a tokio runtime instead.
    ///
    /// A POSIX lock belongs to `lock_owner`, which stands for a process, and not to the
    /// open file. All that an owner holds on a file is to be released when it closes any
    /// descriptor of that file, which arrives as a [`flush`](Self::flush) with the same
    /// `lock_owner`.
    ///
    /// See [`getlk`](Self::getlk) for when the kernel calls this.
    ///
    /// The default answers `ENOSYS`, as that of [`getlk`](Self::getlk) does.
    fn setlk(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        lock_owner: LockOwner,
        start: u64,
        end: u64,
        lock_type: LockType,
        pid: u32,
        non_blocking: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] setlk(ino: {ino:#x?}, fh: {file_handle}, \
                lock_owner: {lock_owner:?}, start: {start}, end: {end}, \
                lock_type: {lock_type:?}, pid: {pid}, non_blocking: {non_blocking})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Take, change or release a BSD lock on an open file, for `flock(2)`.
    ///
    /// A BSD lock always covers the whole file. `lock_type`, `pid` and `non_blocking` are
    /// as for [`setlk`](Self::setlk), and a wait for the lock is made interruptible, and
    /// holds a session thread, in the same way. `non_blocking` is true for `LOCK_NB`, when a
    /// lock that cannot be taken at once is answered `EWOULDBLOCK`.
    ///
    /// A BSD lock belongs to the open file, which `lock_owner` stands for here, and not to
    /// a process. It is shared by the descriptors that were duplicated from the one that
    /// took it, and it is released when the last of them is closed, which arrives as a
    /// [`release`](Self::release) with the same `lock_owner`. On Linux, BSD locks and POSIX
    /// locks do not conflict with each other.
    ///
    /// The kernel calls this only if [`init`](Self::init) asked for
    /// `InitFlags::FUSE_FLOCK_LOCKS`. Without it the kernel keeps track of these locks
    /// itself.
    ///
    /// The default passes the request on to [`setlk`](Self::setlk), as a lock on every byte
    /// of the file.
    fn flock(
        &self,
        context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        lock_owner: LockOwner,
        lock_type: LockType,
        pid: u32,
        non_blocking: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        let whole_file = (0, i64::MAX as u64);
        self.setlk(
            context,
            ino,
            file_handle,
            lock_owner,
            whole_file.0,
            whole_file.1,
            lock_type,
            pid,
            non_blocking,
        )
    }

    /// Read a directory.
    ///
    /// `builder` is empty, and has room for as many bytes of entries as the kernel asked
    /// for. Add the entries of the directory to it, and stop when
    /// [`DirEntListBuilder::add`] returns [`ListFull`], which says that the reply is full.
    /// Then return the list that [`DirEntListBuilder::build`] makes. The kernel is sent the
    /// list that this method returns, and nothing if it returns an error.
    ///
    /// `offset` says where to start. It is 0 at the start of the directory. Otherwise it
    /// is the number that an earlier call gave to `add()` for an entry, and this call
    /// starts with the entry that comes after that one.
    ///
    /// Add nothing once no entries are left: an empty list ends the listing.
    ///
    /// The default answers `ENOSYS`.
    fn readdir(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        _builder: DirEntListBuilder,
    ) -> impl Future<Output = Result<DirEntList>> + Send {
        async move {
            warn!("[Not Implemented] readdir(ino: {ino:#x?}, fh: {file_handle}, offset: {offset})");
            Err(Errno::ENOSYS)
        }
    }

    /// Read a directory, and get the attributes of each entry along with its name.
    ///
    /// This does the work of [`readdir`](Self::readdir) and of a
    /// [`lookup`](Self::lookup) of every entry, in one request. It helps a program that
    /// lists a directory and then examines each file in it, as `ls -l` does. The kernel
    /// then has no need to look up the entries one by one.
    ///
    /// `ino`, `file_handle` and `offset` mean what they do for `readdir()`, and `builder`
    /// is used in the same way. It is empty, and has room for as many bytes of entries as
    /// the kernel asked for. Add the entries to it, and stop when
    /// [`DirEntPlusListBuilder::add`] returns [`ListFull`], which says that the reply is full.
    /// Then return the list that [`DirEntPlusListBuilder::build`] makes. The kernel is
    /// sent the list that this method returns, and nothing if it returns an error.
    ///
    /// Add nothing once no entries are left: an empty list ends the listing.
    ///
    /// # When the kernel asks for it
    ///
    /// The kernel sends this request only if [`init`](Self::init) asked for
    /// `InitFlags::FUSE_DO_READDIRPLUS`. It then uses this method for every read of a
    /// directory, and no longer calls `readdir()`.
    ///
    /// If `init()` also asked for `InitFlags::FUSE_READDIRPLUS_AUTO`, the kernel chooses
    /// between the two methods for each read. The filesystem must then implement both.
    ///
    /// A filesystem that asks for the capability must implement this method. The kernel
    /// does not fall back to `readdir()` when this method answers `ENOSYS`: reading the
    /// directory fails.
    ///
    /// Only Linux sends this request. macOS and FreeBSD do not offer the capability, so
    /// they always use `readdir()`.
    ///
    /// # Lookup counts
    ///
    /// Each entry that the kernel receives counts as one lookup of its inode, as if
    /// `lookup()` had answered with it. The kernel gives that lookup back later through
    /// [`forget`](Self::forget). A filesystem that counts lookups must add one for each
    /// such entry.
    ///
    /// Some entries do not count:
    ///
    /// * The entries named `.` and `..` never count.
    /// * An entry added with [`DirEntPlusListBuilder::add_without_attr`] does not count.
    /// * An entry that did not fit, for which `add()` returned `ListFull`, does not count.
    /// * No entry counts if this method returns an error. The method then returns no list,
    ///   so the kernel receives none of the entries, not even those that `add()` accepted.
    ///
    /// Because of the last case, count the lookups at a point after which the method cannot
    /// fail. The simplest way is to fetch everything first, and then to add the entries,
    /// count them and return the list.
    ///
    /// The default answers `ENOSYS`.
    fn readdirplus(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        _builder: DirEntPlusListBuilder,
    ) -> impl Future<Output = Result<DirEntPlusList>> + Send {
        async move {
            warn!(
                "[Not Implemented] readdirplus(ino: {ino:#x?}, fh: {file_handle}, \
                offset: {offset})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Open a directory.
    ///
    /// The handle in the response is given to every later request on the open directory, up
    /// to its [`releasedir`](Self::releasedir). A filesystem whose directories can change
    /// while they are read needs one to list them consistently. `flags` are those the
    /// directory was opened with. [`Filesystem::opendir`] says what answering `ENOSYS` does.
    ///
    /// The default opens every directory, with handle 0 and no flags.
    fn opendir(
        &self,
        _context: &RequestContext,
        _ino: INodeNo,
        _flags: OpenFlags,
    ) -> impl Future<Output = Result<OpenResponse>> + Send {
        async move { Ok(OpenResponse::new(FileHandle(0), FopenFlags::empty())) }
    }

    /// Release an open directory. Each [`opendir`](Self::opendir) is followed by exactly one
    /// release.
    ///
    /// `flags` are those the directory was opened with. There is no [`RequestContext`],
    /// because the kernel names no caller for a release.
    ///
    /// The default does nothing.
    fn releasedir(
        &self,
        _ino: INodeNo,
        _file_handle: FileHandle,
        _flags: OpenFlags,
    ) -> impl Future<Output = Result<()>> + Send {
        async move { Ok(()) }
    }

    /// Write out what of an open directory is not yet stored, as an `fsync(2)` of it asks.
    /// `datasync` is as for [`fsync`](Self::fsync).
    ///
    /// The default answers `ENOSYS`, after which the kernel takes every such request to
    /// succeed, without asking again.
    fn fsyncdir(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        datasync: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] fsyncdir(ino: {ino:#x?}, fh: {file_handle}, \
                datasync: {datasync})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Get the statistics of the filesystem, which `statfs(2)` and `df` report. `ino` is
    /// the inode that was asked about.
    ///
    /// The default answers as [`Filesystem::statfs`] does: no blocks and no inodes, blocks of
    /// 512 bytes, and names of up to 255.
    fn statfs(
        &self,
        _context: &RequestContext,
        _ino: INodeNo,
    ) -> impl Future<Output = Result<StatfsResponse>> + Send {
        async move { Ok(StatfsResponse::default()) }
    }

    /// Write everything that the filesystem holds to stable storage, for `syncfs(2)`, and
    /// respond once that is done. `ino` is the root of the filesystem.
    ///
    /// On a mount that fuser makes, the kernel calls this only once the filesystem has added
    /// `InitFlags::FUSE_HAS_SYNCFS` in [`init()`](Self::init), and from then on for `sync(2)`
    /// too. It offers that capability from ABI 7.47, and only where `/dev/fuse` was opened with
    /// `CAP_SYS_ADMIN` in the initial user namespace, since a filesystem that is slow to answer
    /// stalls `sync(2)`. Otherwise `syncfs(2)` succeeds without this being called. `fuseblk`
    /// and virtiofs connections, which fuser reaches only through a
    /// [`Session::from_fd`](crate::Session::from_fd), get this call regardless.
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking.
    fn syncfs(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] syncfs(ino: {ino:#x?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Check whether the caller may access a file in the ways of `mask`, for `access(2)`
    /// and `chdir(2)`. Not called when the filesystem is mounted with `default_permissions`,
    /// where the kernel checks by the file's mode.
    ///
    /// The default answers `ENOSYS`, which the kernel takes as leave to allow every access
    /// without asking again.
    fn access(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        mask: AccessFlags,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] access(ino: {ino:#x?}, mask: {mask})");
            Err(Errno::ENOSYS)
        }
    }

    /// Set an extended attribute of a file to `value`.
    ///
    /// `flags` are those of `setxattr(2)`: with `XATTR_CREATE` an attribute that the file
    /// has already is answered `EEXIST`, and with `XATTR_REPLACE` one that it lacks is
    /// answered [`Errno::NO_XATTR`]. Bits that [`XattrFlags`] has no name for are kept.
    ///
    /// `value` is the whole of the attribute. macOS can write its resource fork in parts,
    /// each at a position: that is answered `EINVAL`, without this being called.
    ///
    /// `kill_sgid` asks for the file's sgid bit to be cleared as `system.posix_acl_access` is
    /// set, because the caller is neither in the file's group nor has `CAP_FSETID`, as
    /// `chmod(2)` would. It is only ever set once both `InitFlags::FUSE_POSIX_ACL` and
    /// `InitFlags::FUSE_SETXATTR_EXT` have been negotiated: a filesystem that asks for the
    /// former without the latter is never told.
    ///
    /// The default answers `ENOSYS`, after which the kernel fails every such request itself,
    /// as not supported.
    fn setxattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        name: &OsStr,
        _value: &[u8],
        flags: XattrFlags,
        kill_sgid: bool,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] setxattr(ino: {ino:#x?}, name: {name:?}, flags: {flags:?}, \
                kill_sgid: {kill_sgid})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Get the value of an extended attribute of a file. One that the file lacks is
    /// answered [`Errno::NO_XATTR`].
    ///
    /// The kernel asks for the value or, to size a buffer for it, for its length alone.
    /// Either is answered from the value returned here, and a caller whose buffer is too
    /// small for it gets `ERANGE`.
    ///
    /// The default answers `ENOSYS`, as that of [`setxattr`](Self::setxattr) does.
    fn getxattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        name: &OsStr,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send {
        async move {
            warn!("[Not Implemented] getxattr(ino: {ino:#x?}, name: {name:?})");
            Err(Errno::ENOSYS)
        }
    }

    /// List the names of the extended attributes of a file, each in full, as `user.comment`
    /// is.
    ///
    /// The kernel asks for the names or for the length of their list, and either is
    /// answered from the names returned here, as for [`getxattr`](Self::getxattr).
    ///
    /// The default answers `ENOSYS`, as that of [`setxattr`](Self::setxattr) does.
    fn listxattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
    ) -> impl Future<Output = Result<Vec<OsString>>> + Send {
        async move {
            warn!("[Not Implemented] listxattr(ino: {ino:#x?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Remove an extended attribute of a file. One that the file lacks is answered
    /// [`Errno::NO_XATTR`].
    ///
    /// The default answers `ENOSYS`, as that of [`setxattr`](Self::setxattr) does.
    fn removexattr(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        name: &OsStr,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] removexattr(ino: {ino:#x?}, name: {name:?})");
            Err(Errno::ENOSYS)
        }
    }

    /// Allocate space for the `length` bytes at `offset` of an open file, for `fallocate(2)`
    /// and `posix_fallocate(3)`.
    ///
    /// With no flag in `mode`, the range is allocated, so that a later write to it cannot
    /// fail for lack of space, and the file grows if the range ends past its size. The flags
    /// of `mode` change this: they can keep the size as it is, or ask for the range to be
    /// deallocated or zeroed instead. See [`FallocateFlags`].
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking, and fails every
    /// `fallocate(2)` on the filesystem with `EOPNOTSUPP`.
    fn fallocate(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        length: u64,
        mode: FallocateFlags,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!(
                "[Not Implemented] fallocate(ino: {ino:#x?}, fh: {file_handle}, \
                offset: {offset}, length: {length}, mode: {mode:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Find where the data or the holes of an open file are, for an `lseek(2)` with
    /// `SEEK_DATA` or `SEEK_HOLE`.
    ///
    /// `whence` says which of the two to search for, and the search starts at `offset`: see
    /// [`Whence`] for what each one answers. Respond with the offset that was found, or
    /// with `ENXIO` if there is none, which is always the case when `offset` is at or past
    /// the end of the file.
    ///
    /// The kernel answers the other kinds of `lseek(2)` itself, so this is not called for
    /// them.
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking, and treats every file as
    /// data from start to end, with no holes.
    fn lseek(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        whence: Whence,
    ) -> impl Future<Output = Result<u64>> + Send {
        async move {
            warn!(
                "[Not Implemented] lseek(ino: {ino:#x?}, fh: {file_handle}, \
                offset: {offset}, whence: {whence:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Copy `len` bytes from one open file to another, for `copy_file_range(2)`, so that
    /// the data does not have to pass through the kernel.
    ///
    /// The bytes are read at `offset_in` of the file `ino_in`, and written at `offset_out`
    /// of the file `ino_out`, which may be the same file. Respond with the number of bytes
    /// that were copied. That may be fewer than `len`, for example when the source ends
    /// first: the caller then asks again for the rest.
    ///
    /// A kernel older than ABI 7.45 can only be told of a copy of less than 4 GiB, so for one
    /// of those `len` is cut down to that.
    ///
    /// The default answers `ENOSYS`. The kernel then stops asking, and copies by reading
    /// from one file and writing to the other.
    fn copy_file_range(
        &self,
        _context: &RequestContext,
        ino_in: INodeNo,
        file_handle_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        file_handle_out: FileHandle,
        offset_out: u64,
        len: u64,
        flags: CopyFileRangeFlags,
    ) -> impl Future<Output = Result<u64>> + Send {
        async move {
            warn!(
                "[Not Implemented] copy_file_range(ino_in: {ino_in:#x?}, \
                fh_in: {file_handle_in}, offset_in: {offset_in}, ino_out: {ino_out:#x?}, \
                fh_out: {file_handle_out}, offset_out: {offset_out}, len: {len}, \
                flags: {flags:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Says which events an open file is ready for, for `poll(2)`, `select(2)` and
    /// `epoll(7)`.
    ///
    /// `events` are the events that the caller asks about. Answer with the ones that the
    /// file is ready for now: `POLLIN` if a read would not wait, for example.
    ///
    /// `notifier` is given when a process waits for the file to become ready. Keep it, and
    /// call [`PollNotifier::notify`] once the file may have become ready. The kernel then
    /// asks again. `notifier` is `None` when nothing waits, as when the caller only looks
    /// at what is ready now.
    ///
    /// An error reaches the caller as `POLLERR`.
    ///
    /// The default answers `ENOSYS`. The kernel then takes every file to be always ready to
    /// read and to write, and does not ask again.
    fn poll(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        events: PollEvents,
        notifier: Option<PollNotifier>,
    ) -> impl Future<Output = Result<PollEvents>> + Send {
        async move {
            warn!(
                "[Not Implemented] poll(ino: {ino:#x?}, fh: {file_handle}, \
                events: {events}, notifier: {notifier:?})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Runs a command of `ioctl(2)` on an open file or directory.
    ///
    /// `command` is the number of the command, which also says how much data goes each way.
    /// `in_data` is the data that the caller passes in, and is empty for a command that
    /// takes none. `out_size` is how many bytes the caller has room for: the
    /// [`IoctlResponse`] gives back no more than that.
    ///
    /// `flags` say more about the call: `FUSE_IOCTL_DIR` that it is on a directory, and
    /// `FUSE_IOCTL_32BIT` that the caller is a 32-bit process, whose data may be laid out
    /// differently.
    ///
    /// The kernel takes how much data goes each way from `command` alone, as the `_IOR`,
    /// `_IOW` and `_IOWR` macros encode it. A command whose data holds a pointer to more
    /// data cannot be served, as the filesystem cannot follow the pointer.
    ///
    /// The default answers `ENOSYS`, which the caller sees as `ENOTTY`.
    fn ioctl(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        flags: IoctlFlags,
        command: u32,
        in_data: &[u8],
        out_size: u32,
    ) -> impl Future<Output = Result<IoctlResponse>> + Send {
        async move {
            warn!(
                "[Not Implemented] ioctl(ino: {ino:#x?}, fh: {file_handle}, flags: {flags}, \
                command: {command}, in_data.len(): {}, out_size: {out_size})",
                in_data.len()
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Says where a block of a file is on the block device that holds the filesystem.
    ///
    /// `block` is the index of the block within the file, and `block_size` the size of a
    /// block in bytes. Answer with the index of that block within the device.
    ///
    /// The kernel asks only if the filesystem is mounted on a block device, with the
    /// `blkdev` mount option. An error reaches the caller as block 0, which stands for a
    /// block that is not on the device.
    ///
    /// The default answers `ENOSYS`, after which the kernel does not ask again.
    fn bmap(
        &self,
        _context: &RequestContext,
        ino: INodeNo,
        block_size: u32,
        block: u64,
    ) -> impl Future<Output = Result<u64>> + Send {
        async move {
            warn!(
                "[Not Implemented] bmap(ino: {ino:#x?}, block_size: {block_size}, block: {block})"
            );
            Err(Errno::ENOSYS)
        }
    }

    /// Renames the volume (macOS only). `name` is its new name.
    ///
    /// The default answers `ENOSYS`.
    #[cfg(target_os = "macos")]
    fn setvolname(
        &self,
        _context: &RequestContext,
        name: &OsStr,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            warn!("[Not Implemented] setvolname(name: {name:?})");
            Err(Errno::ENOSYS)
        }
    }
}

// The tests send requests with `SEEK_DATA` and `SEEK_HOLE`, which NetBSD and OpenBSD do not have
#[cfg(all(test, not(any(target_os = "netbsd", target_os = "openbsd"))))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::ErrorKind;
    use std::io::Read;
    use std::io::Write;
    use std::mem::offset_of;
    use std::ops::Range;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::OnceLock;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::task::Wake;
    use std::thread;
    use std::time::UNIX_EPOCH;

    #[cfg(feature = "tokio")]
    use tokio::runtime::Runtime;
    use tokio::sync::Notify;
    use zerocopy::FromZeros;

    use super::*;
    use crate::Config;
    use crate::InitFlags;
    use crate::Session;
    use crate::SessionACL;
    use crate::channel::Channel;
    use crate::dev_fuse::DevFuse;
    use crate::interrupt::InFlight;
    use crate::ll::flags::fattr_flags::FattrFlags;
    use crate::ll::fuse_abi;
    use crate::ll::fuse_abi::fuse_opcode;
    use crate::reply::Reply;
    use crate::reply::ReplySender;
    use crate::request::RequestWithSender;
    use crate::session::FilesystemHolder;
    use crate::session::SessionEventLoop;

    /// Implements none of the methods
    struct Nothing;

    impl AsyncFilesystem for Nothing {}

    /// Sends on what each `forget` was called with
    struct ForgetRecorder(mpsc::Sender<Vec<(INodeNo, u64)>>);

    impl AsyncFilesystem for ForgetRecorder {
        async fn forget(&self, forgets: &[Forget]) {
            let forgets = forgets.iter().map(|f| (f.ino(), f.nlookup())).collect();
            self.0.send(forgets).unwrap();
        }
    }

    /// What a `HandleRecorder` was asked
    #[derive(Debug, PartialEq)]
    enum Call {
        Open(INodeNo, OpenFlags, bool),
        Release(INodeNo, FileHandle, OpenFlags, Option<LockOwner>, bool),
        OpenDir(INodeNo, OpenFlags),
        ReleaseDir(INodeNo, FileHandle, OpenFlags),
    }

    const FILE_HANDLE: FileHandle = FileHandle(0x1234);
    const DIR_HANDLE: FileHandle = FileHandle(0x5678);
    /// The inode that a `HandleRecorder` refuses to open
    const REFUSED: INodeNo = INodeNo(13);

    /// Sends on what it was asked, and opens with handles and flags of its own
    struct HandleRecorder(mpsc::Sender<Call>);

    impl AsyncFilesystem for HandleRecorder {
        async fn open(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            flags: OpenFlags,
            kill_suid_gid: bool,
        ) -> Result<OpenResponse> {
            self.0.send(Call::Open(ino, flags, kill_suid_gid)).unwrap();
            if ino == REFUSED {
                return Err(Errno::EACCES);
            }
            Ok(OpenResponse::new(FILE_HANDLE, FopenFlags::FOPEN_DIRECT_IO))
        }

        async fn release(
            &self,
            ino: INodeNo,
            file_handle: FileHandle,
            flags: OpenFlags,
            lock_owner: Option<LockOwner>,
            flush: bool,
        ) -> Result<()> {
            let call = Call::Release(ino, file_handle, flags, lock_owner, flush);
            self.0.send(call).unwrap();
            Ok(())
        }

        async fn opendir(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            flags: OpenFlags,
        ) -> Result<OpenResponse> {
            self.0.send(Call::OpenDir(ino, flags)).unwrap();
            Ok(OpenResponse::new(DIR_HANDLE, FopenFlags::FOPEN_CACHE_DIR))
        }

        async fn releasedir(
            &self,
            ino: INodeNo,
            file_handle: FileHandle,
            flags: OpenFlags,
        ) -> Result<()> {
            self.0
                .send(Call::ReleaseDir(ino, file_handle, flags))
                .unwrap();
            Err(Errno::EIO)
        }
    }

    /// The id of the backing file by which a `Backed` opens every file
    const BACKING: u32 = 7;

    /// Opens and creates its files in passthrough mode. The device of a test registers no
    /// backing file, so it answers with an id that it wraps instead. Sends on whether each
    /// method was refused a backing file for not being one that opens a file
    struct Backed(mpsc::Sender<bool>);

    impl Backed {
        /// Whether a method with `context` is refused a backing file, before the device is
        /// asked for one
        fn refused(context: &RequestContext) -> bool {
            let error = context.open_backing(io::stderr()).unwrap_err();
            error.kind() == ErrorKind::Unsupported
        }

        fn opened(&self, context: &RequestContext) -> OpenResponse {
            self.0.send(Self::refused(context)).unwrap();
            // SAFETY: nothing else has the id, and it is taken back before it is closed
            let backing = unsafe { context.wrap_backing(BACKING) }.unwrap();
            let flags = FopenFlags::FOPEN_KEEP_CACHE;
            let opened = OpenResponse::passthrough(FILE_HANDLE, flags, &backing);
            assert_eq!(backing.into_raw(), BACKING);
            opened
        }
    }

    impl AsyncFilesystem for Backed {
        async fn getattr(
            &self,
            context: &RequestContext,
            _: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            self.0.send(Self::refused(context)).unwrap();
            // SAFETY: nothing is wrapped
            let wrapped = unsafe { context.wrap_backing(BACKING) };
            assert_eq!(wrapped.unwrap_err().kind(), ErrorKind::Unsupported);
            Ok(AttrResponse::new(ATTR_TTL, ANSWER))
        }

        async fn open(
            &self,
            context: &RequestContext,
            _: INodeNo,
            _: OpenFlags,
            _: bool,
        ) -> Result<OpenResponse> {
            Ok(self.opened(context))
        }

        async fn create(
            &self,
            context: &RequestContext,
            _: INodeNo,
            _: &OsStr,
            _: Mode,
            _: Mode,
            _: OpenFlags,
            _: bool,
            _: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let entry = EntryResponse::new(ATTR_TTL, ENTRY_TTL, ANSWER, Generation(5));
            Ok((entry, self.opened(context)))
        }

        async fn tmpfile(
            &self,
            context: &RequestContext,
            _: INodeNo,
            _: Mode,
            _: Mode,
            _: OpenFlags,
            _: bool,
            _: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let entry = EntryResponse::new(ATTR_TTL, ENTRY_TTL, ANSWER, Generation(5));
            Ok((entry, self.opened(context)))
        }
    }

    /// What a `Waiter` did
    #[derive(Debug, PartialEq)]
    enum Event {
        /// A wait started
        Started,
        Dropped,
        Destroyed,
    }

    /// The inode whose `getattr` waits within `interruptible()`, as that of the root does
    const WAITS: INodeNo = INodeNo(20);
    /// The inode whose `getattr` waits to be let go outside of `interruptible()`, and answers
    const ANSWERS: INodeNo = INodeNo(21);
    /// The inode whose `getattr` waits to be let go outside of `interruptible()`, and then as
    /// that of `WAITS` does
    const WAITS_AFTER: INodeNo = INodeNo(22);

    const ANSWER: FileAttr = FileAttr {
        ino: ANSWERS,
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: FileType::RegularFile,
        perm: 0o644,
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 512,
        flags: 0,
    };

    /// Sends on that it was dropped
    struct OnDrop(mpsc::Sender<Event>);

    impl Drop for OnDrop {
        fn drop(&mut self) {
            // Nobody listens once a test has failed
            let _ = self.0.send(Event::Dropped);
        }
    }

    /// Its `getattr` waits, in the way of the inode asked for, and its `flush` and its
    /// `release` to be let go. Sends on what each does. Its `lookup` finds `ANSWER` by every
    /// name: a file to open, and to flush by closing it, where the filesystem is mounted
    struct Waiter {
        events: mpsc::Sender<Event>,
        /// Ends one wait: of a `getattr` outside of `interruptible()`; of a `flush` or a
        /// `release`; or of what is interruptible, with an error, so that a test of a wait
        /// that is not interrupted fails rather than hangs
        let_go: Arc<Notify>,
        /// The thread whose requests for the root wait, where the filesystem is mounted:
        /// others fail
        caller: Arc<AtomicU32>,
    }

    impl Waiter {
        fn new() -> (Self, mpsc::Receiver<Event>) {
            let (events, received) = mpsc::channel();
            let waiter = Self {
                events,
                let_go: Arc::default(),
                caller: Arc::default(),
            };
            (waiter, received)
        }

        fn send(&self, event: Event) {
            self.events.send(event).unwrap();
        }
    }

    impl AsyncFilesystem for Waiter {
        async fn lookup(&self, _: &RequestContext, _: INodeNo, _: &OsStr) -> Result<EntryResponse> {
            Ok(EntryResponse::new(
                ATTR_TTL,
                ENTRY_TTL,
                ANSWER,
                Generation(0),
            ))
        }

        async fn getattr(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            let caller = self.caller.load(Ordering::SeqCst);
            if ino == INodeNo::ROOT && context.pid() != caller {
                return Err(Errno::EIO);
            }
            if ino == ANSWERS || ino == WAITS_AFTER {
                self.send(Event::Started);
                self.let_go.notified().await;
                if ino == ANSWERS {
                    return Ok(AttrResponse::new(Duration::ZERO, ANSWER));
                }
            }
            context
                .interruptible(async {
                    // Sent once there is a guard to drop, so that an interrupt sent after it
                    // is seen to drop it
                    let _dropped = OnDrop(self.events.clone());
                    self.send(Event::Started);
                    self.let_go.notified().await;
                })
                .await?;
            Err(Errno::EIO)
        }

        async fn destroy(&self) {
            // Nobody listens once a test has ended
            let _ = self.events.send(Event::Destroyed);
        }

        async fn flush(
            &self,
            context: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: LockOwner,
        ) -> Result<()> {
            self.send(Event::Started);
            // Never ends early, as a flush is not interrupted
            context.interruptible(self.let_go.notified()).await
        }

        async fn release(
            &self,
            _: INodeNo,
            _: FileHandle,
            _: OpenFlags,
            _: Option<LockOwner>,
            _: bool,
        ) -> Result<()> {
            self.send(Event::Started);
            self.let_go.notified().await;
            Ok(())
        }
    }

    /// The inode whose attributes a `Setter` does not change
    const READ_ONLY: INodeNo = INodeNo(50);

    /// Sends on what each `setattr` was called with, and answers with `ANSWER`
    struct Setter(mpsc::Sender<(INodeNo, SetAttr, Option<FileHandle>, bool)>);

    impl AsyncFilesystem for Setter {
        async fn setattr(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            changes: SetAttr,
            file_handle: Option<FileHandle>,
            kill_suid_gid: bool,
        ) -> Result<AttrResponse> {
            let asked = (ino, changes, file_handle, kill_suid_gid);
            self.0.send(asked).unwrap();
            if ino == READ_ONLY {
                return Err(Errno::EROFS);
            }
            Ok(AttrResponse::new(ATTR_TTL, ANSWER))
        }
    }

    /// The inode that an `Extender` answers nothing about but `EIO`
    const BROKEN: INodeNo = INodeNo(70);
    /// When the file that an `Extender` describes was made, since the epoch
    const BORN: Duration = Duration::new(1_700_000_000, 250);

    /// What an `Extender` was asked
    #[derive(Debug, PartialEq)]
    enum Extended {
        Statx(INodeNo, Option<FileHandle>, StatxMask),
        TmpFile(INodeNo, Mode, Mode, OpenFlags, bool, Owner),
        SyncFs(INodeNo),
    }

    /// Sends on what it was asked, and answers with `ANSWER`, which was made at `BORN`
    struct Extender(mpsc::Sender<Extended>);

    impl Extender {
        fn asked(&self, ino: INodeNo, asked: Extended) -> Result<()> {
            self.0.send(asked).unwrap();
            if ino == BROKEN {
                return Err(Errno::EIO);
            }
            Ok(())
        }
    }

    impl AsyncFilesystem for Extender {
        async fn statx(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: Option<FileHandle>,
            mask: StatxMask,
        ) -> Result<StatxResponse> {
            self.asked(ino, Extended::Statx(ino, file_handle, mask))?;
            let attr = StatxAttr {
                btime: Some(UNIX_EPOCH + BORN),
                ..ANSWER.into()
            };
            Ok(StatxResponse::new(ATTR_TTL, attr))
        }

        async fn tmpfile(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            mode: Mode,
            umask: Mode,
            flags: OpenFlags,
            kill_suid_gid: bool,
            owner: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let tmpfile = Extended::TmpFile(parent, mode, umask, flags, kill_suid_gid, owner);
            self.asked(parent, tmpfile)?;
            let entry = EntryResponse::new(ATTR_TTL, ENTRY_TTL, ANSWER, Generation(5));
            let open = OpenResponse::new(FILE_HANDLE, FopenFlags::FOPEN_DIRECT_IO);
            Ok((entry, open))
        }

        async fn syncfs(&self, _: &RequestContext, ino: INodeNo) -> Result<()> {
            self.asked(ino, Extended::SyncFs(ino))
        }
    }

    /// What a `Maker` was asked to make
    #[derive(Debug, PartialEq)]
    enum Made {
        Node(INodeNo, OsString, FileType, Mode, Mode, u32, Owner),
        Dir(INodeNo, OsString, Mode, Mode, Owner),
        Link(INodeNo, OsString, PathBuf, Owner),
        File(INodeNo, OsString, Mode, Mode, OpenFlags, bool, Owner),
    }

    /// Two names, each with the NUL that ends it in a request: a `Maker` makes nothing by
    /// the second
    const NEW: &[u8; 8] = b"new.txt\0";
    const TAKEN: &[u8; 8] = b"taken.x\0";

    /// Sends on what it was asked to make, and answers that `ANSWER` was made
    struct Maker(mpsc::Sender<Made>);

    impl Maker {
        fn made(&self, name: &OsStr, made: Made) -> Result<EntryResponse> {
            self.0.send(made).unwrap();
            if name.as_bytes() == &TAKEN[..7] {
                return Err(Errno::EEXIST);
            }
            let generation = Generation(5);
            Ok(EntryResponse::new(ATTR_TTL, ENTRY_TTL, ANSWER, generation))
        }
    }

    impl AsyncFilesystem for Maker {
        async fn mknod(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            kind: FileType,
            mode: Mode,
            umask: Mode,
            rdev: u32,
            owner: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let name_made = name.to_os_string();
            let node = Made::Node(parent, name_made, kind, mode, umask, rdev, owner);
            self.made(name, node)
        }

        async fn mkdir(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            mode: Mode,
            umask: Mode,
            owner: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let dir = Made::Dir(parent, name.to_os_string(), mode, umask, owner);
            self.made(name, dir)
        }

        async fn symlink(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            link_name: &OsStr,
            target: &Path,
            owner: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let link = Made::Link(
                parent,
                link_name.to_os_string(),
                target.to_path_buf(),
                owner,
            );
            self.made(link_name, link)
        }

        async fn create(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            mode: Mode,
            umask: Mode,
            flags: OpenFlags,
            kill_suid_gid: bool,
            owner: Owner,
            _: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let name_made = name.to_os_string();
            let file = Made::File(parent, name_made, mode, umask, flags, kill_suid_gid, owner);
            let open = OpenResponse::new(FILE_HANDLE, FopenFlags::FOPEN_DIRECT_IO);
            Ok((self.made(name, file)?, open))
        }
    }

    /// What a `Changer` was asked to change
    #[derive(Debug, PartialEq)]
    enum Change {
        Unlink(INodeNo, OsString),
        Rmdir(INodeNo, OsString),
        Rename(
            INodeNo,
            OsString,
            INodeNo,
            OsString,
            RenameFlags,
            Option<Owner>,
        ),
        Link(INodeNo, INodeNo, OsString),
    }

    /// A name to rename to, with the NUL that ends it in a request
    const RENAMED: &[u8; 8] = b"renamed\0";

    /// Sends on what it was asked to change, and says of the name `TAKEN` that it is busy
    struct Changer(mpsc::Sender<Change>);

    impl Changer {
        fn change(&self, name: &OsStr, change: Change) -> Result<()> {
            self.0.send(change).unwrap();
            if name.as_bytes() == &TAKEN[..7] {
                return Err(Errno::EBUSY);
            }
            Ok(())
        }
    }

    impl AsyncFilesystem for Changer {
        async fn unlink(&self, _: &RequestContext, parent: INodeNo, name: &OsStr) -> Result<()> {
            self.change(name, Change::Unlink(parent, name.to_os_string()))
        }

        async fn rmdir(&self, _: &RequestContext, parent: INodeNo, name: &OsStr) -> Result<()> {
            self.change(name, Change::Rmdir(parent, name.to_os_string()))
        }

        async fn rename(
            &self,
            _: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            new_parent: INodeNo,
            new_name: &OsStr,
            flags: RenameFlags,
            owner: Option<Owner>,
        ) -> Result<()> {
            let (from, to) = (name.to_os_string(), new_name.to_os_string());
            let rename = Change::Rename(parent, from, new_parent, to, flags, owner);
            self.change(new_name, rename)
        }

        async fn link(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            new_parent: INodeNo,
            new_name: &OsStr,
        ) -> Result<EntryResponse> {
            let link = Change::Link(ino, new_parent, new_name.to_os_string());
            self.change(new_name, link)?;
            let generation = Generation(5);
            Ok(EntryResponse::new(ATTR_TTL, ENTRY_TTL, ANSWER, generation))
        }
    }

    /// The inode that a `Describer` has a link at
    const LINK: INodeNo = INodeNo(30);
    /// Where that link leads
    const TARGET: &str = "where/the link leads";

    /// Answers for `LINK` alone: where it leads, with statistics that count up from 1, and
    /// that it may be read and searched
    struct Describer;

    impl AsyncFilesystem for Describer {
        async fn readlink(&self, _: &RequestContext, ino: INodeNo) -> Result<PathBuf> {
            if ino != LINK {
                return Err(Errno::EINVAL);
            }
            Ok(PathBuf::from(TARGET))
        }

        async fn statfs(&self, _: &RequestContext, ino: INodeNo) -> Result<StatfsResponse> {
            if ino != LINK {
                return Err(Errno::EIO);
            }
            Ok(StatfsResponse {
                blocks: 1,
                bfree: 2,
                bavail: 3,
                files: 4,
                ffree: 5,
                bsize: 6,
                namelen: 7,
                frsize: 8,
            })
        }

        async fn access(&self, _: &RequestContext, ino: INodeNo, mask: AccessFlags) -> Result<()> {
            if ino != LINK || mask != AccessFlags::R_OK | AccessFlags::X_OK {
                return Err(Errno::EACCES);
            }
            Ok(())
        }
    }

    /// What a `Reader` reads from
    const CONTENT: &[u8] = b"content of a file";

    /// The part of `CONTENT` that was read, which sends on that it was dropped
    struct Held {
        read: Range<usize>,
        _dropped: OnDrop,
    }

    impl AsRef<[u8]> for Held {
        fn as_ref(&self) -> &[u8] {
            &CONTENT[self.read.clone()]
        }
    }

    /// Its `read` lends what was asked for of `CONTENT`
    struct Reader(mpsc::Sender<Event>);

    impl AsyncFilesystem for Reader {
        async fn read(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            offset: u64,
            size: u32,
            _: OpenFlags,
            _: Option<LockOwner>,
        ) -> Result<ReadResponse> {
            let held = Held {
                read: offset as usize..offset as usize + size as usize,
                _dropped: OnDrop(self.0.clone()),
            };
            Ok(ReadResponse::new(held))
        }
    }

    /// What is left of a file from an offset on
    struct Rest {
        file: Arc<[u8]>,
        offset: usize,
    }

    impl AsRef<[u8]> for Rest {
        fn as_ref(&self) -> &[u8] {
            &self.file[self.offset..]
        }
    }

    /// Has one file, by every name. Its `read` lends all of the file from the offset on,
    /// however little was asked for
    struct Lender(Arc<[u8]>);

    impl Lender {
        fn file(&self) -> FileAttr {
            FileAttr {
                size: self.0.len() as u64,
                ..ANSWER
            }
        }
    }

    impl AsyncFilesystem for Lender {
        async fn lookup(&self, _: &RequestContext, _: INodeNo, _: &OsStr) -> Result<EntryResponse> {
            Ok(EntryResponse::new(
                ATTR_TTL,
                ENTRY_TTL,
                self.file(),
                Generation(0),
            ))
        }

        async fn getattr(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            let root = FileAttr {
                ino: INodeNo::ROOT,
                kind: FileType::Directory,
                ..ANSWER
            };
            let attr = if ino == INodeNo::ROOT {
                root
            } else {
                self.file()
            };
            Ok(AttrResponse::new(ATTR_TTL, attr))
        }

        async fn read(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            offset: u64,
            _: u32,
            _: OpenFlags,
            _: Option<LockOwner>,
        ) -> Result<ReadResponse> {
            let rest = Rest {
                file: self.0.clone(),
                offset: (offset as usize).min(self.0.len()),
            };
            Ok(ReadResponse::new(rest))
        }
    }

    /// What a `Storer` was asked to store
    #[derive(Debug, PartialEq)]
    enum Stored {
        Write(
            INodeNo,
            FileHandle,
            u64,
            Vec<u8>,
            WriteFlags,
            OpenFlags,
            Option<LockOwner>,
        ),
        Flush(INodeNo, FileHandle, LockOwner),
        Fsync(INodeNo, FileHandle, bool),
        Fsyncdir(INodeNo, FileHandle, bool),
    }

    /// The inode that a `Storer` has no space for
    const FULL: INodeNo = INodeNo(40);
    /// How much of each write a `Storer` says it wrote
    const WRITTEN: u32 = 5;

    /// Sends on what it was asked to store, and has space for all but `FULL`
    struct Storer(mpsc::Sender<Stored>);

    impl Storer {
        fn store(&self, ino: INodeNo, stored: Stored) -> Result<()> {
            self.0.send(stored).unwrap();
            if ino == FULL {
                return Err(Errno::ENOSPC);
            }
            Ok(())
        }
    }

    impl AsyncFilesystem for Storer {
        async fn write(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            data: WriteData,
            write_flags: WriteFlags,
            flags: OpenFlags,
            lock_owner: Option<LockOwner>,
        ) -> Result<u32> {
            let write = Stored::Write(
                ino,
                file_handle,
                offset,
                data.to_vec(),
                write_flags,
                flags,
                lock_owner,
            );
            self.store(ino, write)?;
            Ok(WRITTEN)
        }

        async fn flush(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            lock_owner: LockOwner,
        ) -> Result<()> {
            self.store(ino, Stored::Flush(ino, file_handle, lock_owner))
        }

        async fn fsync(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            datasync: bool,
        ) -> Result<()> {
            self.store(ino, Stored::Fsync(ino, file_handle, datasync))
        }

        async fn fsyncdir(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            datasync: bool,
        ) -> Result<()> {
            self.store(ino, Stored::Fsyncdir(ino, file_handle, datasync))
        }
    }

    /// Keeps the data of a write, and answers the next read with it
    struct Keeper(Mutex<Option<WriteData>>);

    impl AsyncFilesystem for Keeper {
        async fn write(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: u64,
            data: WriteData,
            _: WriteFlags,
            _: OpenFlags,
            _: Option<LockOwner>,
        ) -> Result<u32> {
            let written = data.len() as u32;
            *self.0.lock() = Some(data);
            Ok(written)
        }

        async fn read(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: u64,
            _: u32,
            _: OpenFlags,
            _: Option<LockOwner>,
        ) -> Result<ReadResponse> {
            let kept = self.0.lock().take().ok_or(Errno::EIO)?;
            Ok(ReadResponse::new(kept))
        }
    }

    const ATTR_TTL: Duration = Duration::from_secs(3);
    const ENTRY_TTL: Duration = Duration::from_millis(7500);

    /// Its `lookup` finds `ANSWER` by every name
    struct Finder;

    impl AsyncFilesystem for Finder {
        async fn lookup(&self, _: &RequestContext, _: INodeNo, _: &OsStr) -> Result<EntryResponse> {
            Ok(EntryResponse::new(
                ATTR_TTL,
                ENTRY_TTL,
                ANSWER,
                Generation(0),
            ))
        }
    }

    /// What a `Locker` or a `Flocker` was asked, or that the wait for a lock was dropped.
    /// The last of what a lock was asked with is `non_blocking`
    #[derive(Debug, PartialEq)]
    enum Locked {
        Get(INodeNo, FileHandle, LockOwner, u64, u64, LockType),
        Set(
            INodeNo,
            FileHandle,
            LockOwner,
            u64,
            u64,
            LockType,
            u32,
            bool,
        ),
        Flock(INodeNo, FileHandle, LockOwner, LockType, u32, bool),
        Abandoned,
    }

    /// The inode whose bytes 100 to 199 are locked, by the process `HOLDER`
    const CONTENDED: INodeNo = INodeNo(80);
    const HOLDER: u32 = 4242;

    /// The types of lock as a request names them, which are of another type on macOS
    #[allow(clippy::unnecessary_cast)]
    const RDLCK: i32 = libc::F_RDLCK as i32;
    #[allow(clippy::unnecessary_cast)]
    const WRLCK: i32 = libc::F_WRLCK as i32;
    #[allow(clippy::unnecessary_cast)]
    const UNLCK: i32 = libc::F_UNLCK as i32;

    /// Sends on that it was dropped, as a wait for a lock is when it is given up
    struct Abandon(mpsc::Sender<Locked>);

    impl Drop for Abandon {
        fn drop(&mut self) {
            // Nobody listens once a test has ended
            let _ = self.0.send(Locked::Abandoned);
        }
    }

    /// Sends on the POSIX locks that it was asked about. Every lock is free but the one on
    /// `CONTENDED`, which is never released. It has no `flock` of its own
    struct Locker(mpsc::Sender<Locked>);

    impl AsyncFilesystem for Locker {
        async fn getlk(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            lock_owner: LockOwner,
            start: u64,
            end: u64,
            lock_type: LockType,
        ) -> Result<Option<LockResponse>> {
            let get = Locked::Get(ino, file_handle, lock_owner, start, end, lock_type);
            self.0.send(get).unwrap();
            if ino == CONTENDED {
                return Ok(Some(LockResponse::new(100, 199, LockType::Read, HOLDER)));
            }
            Ok(None)
        }

        async fn setlk(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            lock_owner: LockOwner,
            start: u64,
            end: u64,
            lock_type: LockType,
            pid: u32,
            non_blocking: bool,
        ) -> Result<()> {
            let set = Locked::Set(
                ino,
                file_handle,
                lock_owner,
                start,
                end,
                lock_type,
                pid,
                non_blocking,
            );
            self.0.send(set).unwrap();
            if ino != CONTENDED {
                return Ok(());
            }
            if non_blocking {
                return Err(Errno::EAGAIN);
            }
            let _abandon = Abandon(self.0.clone());
            context.interruptible(std::future::pending()).await?
        }
    }

    /// Sends on the BSD locks that it was asked for, and grants all but one on `CONTENDED`
    struct Flocker(mpsc::Sender<Locked>);

    impl AsyncFilesystem for Flocker {
        async fn flock(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            lock_owner: LockOwner,
            lock_type: LockType,
            pid: u32,
            non_blocking: bool,
        ) -> Result<()> {
            let flock = Locked::Flock(ino, file_handle, lock_owner, lock_type, pid, non_blocking);
            self.0.send(flock).unwrap();
            if ino == CONTENDED {
                return Err(Errno::EAGAIN);
            }
            Ok(())
        }
    }

    /// What the kernel offers a filesystem in `handshake`
    const OFFERED: InitFlags = InitFlags::FUSE_ASYNC_READ.union(InitFlags::FUSE_POSIX_LOCKS);

    /// Asks for POSIX locks when it is initialized, unless that is to fail, and sends on what
    /// the kernel offered it when it is destroyed
    struct LockAsker {
        init_fails: bool,
        /// Kept by `init`
        offered: OnceLock<InitFlags>,
        destroyed: mpsc::Sender<Option<InitFlags>>,
    }

    impl LockAsker {
        fn new(init_fails: bool) -> (Self, mpsc::Receiver<Option<InitFlags>>) {
            let (destroyed, received) = mpsc::channel();
            let asker = Self {
                init_fails,
                offered: OnceLock::new(),
                destroyed,
            };
            (asker, received)
        }
    }

    impl AsyncFilesystem for LockAsker {
        async fn init(&self, config: &mut KernelConfig) -> io::Result<()> {
            if self.init_fails {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
            self.offered.set(config.capabilities()).unwrap();
            config
                .add_capabilities(InitFlags::FUSE_POSIX_LOCKS)
                .map_err(|_| io::Error::from_raw_os_error(libc::ENOTSUP))
        }

        async fn destroy(&self) {
            // Nobody listens once a test has ended
            let _ = self.destroyed.send(self.offered.get().copied());
        }
    }

    /// `XATTR_CREATE` as Linux numbers it, by which an `Attributed` sets an attribute only
    /// if the file lacks it
    const CREATE: XattrFlags = XattrFlags::from_bits_retain(1);

    /// Keeps the extended attributes of its files, by inode and name
    #[derive(Default)]
    struct Attributed(Mutex<BTreeMap<(INodeNo, OsString), Vec<u8>>>);

    impl AsyncFilesystem for Attributed {
        async fn setxattr(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            name: &OsStr,
            value: &[u8],
            flags: XattrFlags,
            _: bool,
        ) -> Result<()> {
            let mut attributes = self.0.lock();
            let key = (ino, name.to_os_string());
            if flags.contains(CREATE) && attributes.contains_key(&key) {
                return Err(Errno::EEXIST);
            }
            attributes.insert(key, value.to_vec());
            Ok(())
        }

        async fn getxattr(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            name: &OsStr,
        ) -> Result<Vec<u8>> {
            let attributes = self.0.lock();
            let value = attributes.get(&(ino, name.to_os_string()));
            value.cloned().ok_or(Errno::NO_XATTR)
        }

        async fn listxattr(&self, _: &RequestContext, ino: INodeNo) -> Result<Vec<OsString>> {
            let attributes = self.0.lock();
            let of_the_file = attributes.keys().filter(|(of, _)| *of == ino);
            Ok(of_the_file.map(|(_, name)| name.clone()).collect())
        }

        async fn removexattr(&self, _: &RequestContext, ino: INodeNo, name: &OsStr) -> Result<()> {
            let removed = self.0.lock().remove(&(ino, name.to_os_string()));
            removed.map(drop).ok_or(Errno::NO_XATTR)
        }
    }

    /// What a `Device` was asked
    #[derive(Debug, PartialEq)]
    enum Asked {
        /// The last is the handle of the notifier, where there is one
        Poll(INodeNo, FileHandle, PollEvents, Option<u64>),
        Ioctl(INodeNo, FileHandle, IoctlFlags, u32, Vec<u8>, u32),
        Bmap(INodeNo, u32, u64),
        #[cfg(target_os = "macos")]
        SetVolName(OsString),
    }

    /// The inode that a `Device` fails every request for
    const FAULTY: INodeNo = INodeNo(90);
    /// What every file of a `Device` is ready for
    const READY: PollEvents = PollEvents::POLLIN.union(PollEvents::POLLHUP);

    /// Sends on what it was asked. Whatever waits for a file is notified at once. An ioctl
    /// gives its data back reversed, and the length of that as its result. A block is on
    /// the device at twice its index
    struct Device(mpsc::Sender<Asked>);

    impl Device {
        fn ask(&self, ino: INodeNo, asked: Asked) -> Result<()> {
            self.0.send(asked).unwrap();
            if ino == FAULTY {
                return Err(Errno::EPERM);
            }
            Ok(())
        }
    }

    impl AsyncFilesystem for Device {
        async fn poll(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            events: PollEvents,
            notifier: Option<PollNotifier>,
        ) -> Result<PollEvents> {
            let handle = notifier.as_ref().map(|notifier| notifier.handle().0);
            self.ask(ino, Asked::Poll(ino, file_handle, events, handle))?;
            if let Some(notifier) = notifier {
                notifier.notify().unwrap();
            }
            Ok(READY)
        }

        async fn ioctl(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            flags: IoctlFlags,
            command: u32,
            in_data: &[u8],
            out_size: u32,
        ) -> Result<IoctlResponse> {
            let data = in_data.to_vec();
            self.ask(
                ino,
                Asked::Ioctl(ino, file_handle, flags, command, data, out_size),
            )?;
            let reversed: Vec<u8> = in_data.iter().rev().copied().collect();
            Ok(IoctlResponse::new(reversed.len() as i32, reversed))
        }

        async fn bmap(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            block_size: u32,
            block: u64,
        ) -> Result<u64> {
            self.ask(ino, Asked::Bmap(ino, block_size, block))?;
            Ok(block * 2)
        }

        #[cfg(target_os = "macos")]
        async fn setvolname(&self, _: &RequestContext, name: &OsStr) -> Result<()> {
            let ino = if name == "faulty" {
                FAULTY
            } else {
                INodeNo::ROOT
            };
            self.ask(ino, Asked::SetVolName(name.to_os_string()))
        }
    }

    /// What a `Ranger` was asked to do to a range of a file
    #[derive(Debug, PartialEq)]
    enum Ranged {
        Fallocate(INodeNo, FileHandle, u64, u64, FallocateFlags),
        Lseek(INodeNo, FileHandle, u64, Whence),
        Copy(
            (INodeNo, FileHandle, u64),
            (INodeNo, FileHandle, u64),
            u64,
            CopyFileRangeFlags,
        ),
    }

    /// The inode that a `Ranger` does nothing to
    const FIXED: INodeNo = INodeNo(60);
    /// The offset that a `Ranger` claims to have copied more from than it was asked to
    const MISCOUNTED: u64 = 1 << 40;

    /// Sends on what it was asked to do to a range. Data or a hole is found at twice the
    /// offset, and all that it is asked to copy is copied
    struct Ranger(mpsc::Sender<Ranged>);

    impl Ranger {
        fn range(&self, ino: INodeNo, ranged: Ranged) -> Result<()> {
            self.0.send(ranged).unwrap();
            if ino == FIXED {
                return Err(Errno::EPERM);
            }
            Ok(())
        }
    }

    impl AsyncFilesystem for Ranger {
        async fn fallocate(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            length: u64,
            mode: FallocateFlags,
        ) -> Result<()> {
            let fallocate = Ranged::Fallocate(ino, file_handle, offset, length, mode);
            self.range(ino, fallocate)
        }

        async fn lseek(
            &self,
            _: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            whence: Whence,
        ) -> Result<u64> {
            self.range(ino, Ranged::Lseek(ino, file_handle, offset, whence))?;
            Ok(offset.saturating_mul(2))
        }

        async fn copy_file_range(
            &self,
            _: &RequestContext,
            ino_in: INodeNo,
            file_handle_in: FileHandle,
            offset_in: u64,
            ino_out: INodeNo,
            file_handle_out: FileHandle,
            offset_out: u64,
            len: u64,
            flags: CopyFileRangeFlags,
        ) -> Result<u64> {
            let from = (ino_in, file_handle_in, offset_in);
            let to = (ino_out, file_handle_out, offset_out);
            self.range(ino_in, Ranged::Copy(from, to, len, flags))?;
            if offset_in == MISCOUNTED {
                return Ok((1 << 32) + 1);
            }
            Ok(len)
        }
    }

    #[repr(C, align(8))]
    struct AlignedRequest([u8; 168]);

    impl AlignedRequest {
        fn unique(&self) -> u64 {
            u64::from_ne_bytes(self.0[8..16].try_into().unwrap())
        }
    }

    /// A request for `nodeid` with the arguments `words`, as the kernel would send it
    fn raw_request(opcode: fuse_opcode, nodeid: u64, words: &[u64]) -> AlignedRequest {
        // Even, as the kernel numbers requests
        static UNIQUE: AtomicU64 = AtomicU64::new(2);
        let len = 40 + 8 * words.len();
        let mut data = AlignedRequest([0; 168]);
        data.0[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        data.0[4..8].copy_from_slice(&(opcode as u32).to_ne_bytes());
        data.0[8..16].copy_from_slice(&UNIQUE.fetch_add(2, Ordering::Relaxed).to_ne_bytes());
        data.0[16..24].copy_from_slice(&nodeid.to_ne_bytes());
        for (i, word) in words.iter().enumerate() {
            data.0[40 + 8 * i..48 + 8 * i].copy_from_slice(&word.to_ne_bytes());
        }
        data
    }

    /// A `getattr` of `ino`: fuse_getattr_in is flags and a handle, neither of them set
    fn getattr_request(ino: INodeNo) -> AlignedRequest {
        raw_request(fuse_opcode::FUSE_GETATTR, ino.0, &[0, 0])
    }

    /// A setattr of `ino` in which only the fields that `valid` names count, though each
    /// has a value. fuse_setattr_in is which are valid, a handle, a size and a lock owner,
    /// the seconds of three times and then their nanoseconds, a mode, a user and a group,
    /// to which macOS adds three more times and flags
    fn setattr_request(ino: INodeNo, valid: FattrFlags) -> AlignedRequest {
        let mut words = vec![
            pair(valid.bits(), 0),
            FILE_HANDLE.0,
            4096,
            0,
            5,
            6,
            7,
            pair(50, 60),
            // The mode is that of a regular file, S_IFREG, with its permissions
            pair(70, 0o100_640),
            pair(0, 1000),
            pair(100, 0),
        ];
        if cfg!(target_os = "macos") {
            words.extend([0; 5]);
        }
        raw_request(fuse_opcode::FUSE_SETATTR, ino.0, &words)
    }

    /// The interrupt of the request `unique`, which is all that fuse_interrupt_in is
    fn interrupt_request(unique: u64) -> AlignedRequest {
        raw_request(fuse_opcode::FUSE_INTERRUPT, 0, &[unique])
    }

    /// Whom `by_owner` has a request come from, and so who owns what it makes
    const OWNER: Owner = Owner {
        uid: 1000,
        gid: 100,
        supplementary_gid: None,
    };

    /// `request` as sent by `OWNER`, whose ids follow the inode in its header
    fn by_owner(mut request: AlignedRequest) -> AlignedRequest {
        request.0[24..28].copy_from_slice(&OWNER.uid.to_ne_bytes());
        request.0[28..32].copy_from_slice(&OWNER.gid.to_ne_bytes());
        request
    }

    /// The three requests about a lock: for the one that stands in the way, and to set one
    /// if that can be done at once, or else once it can be done
    #[derive(Clone, Copy)]
    enum LockAsk {
        Get,
        Set,
        SetAndWait,
    }

    /// A request about a lock on the bytes `range` of `ino`, by `FILE_HANDLE` and the owner
    /// 77. fuse_lk_in is the handle, the owner, the first and the last byte, the type and
    /// the process, and then flags, the first of which is that the lock is a BSD one
    fn lock_request(
        ask: LockAsk,
        ino: INodeNo,
        range: (u64, u64),
        (typ, pid): (i32, u32),
        flock: bool,
    ) -> AlignedRequest {
        let lk_in = [
            FILE_HANDLE.0,
            77,
            range.0,
            range.1,
            pair(typ as u32, pid),
            pair(u32::from(flock), 0),
        ];
        let opcode = match ask {
            LockAsk::Get => fuse_opcode::FUSE_GETLK,
            LockAsk::Set => fuse_opcode::FUSE_SETLK,
            LockAsk::SetAndWait => fuse_opcode::FUSE_SETLKW,
        };
        raw_request(opcode, ino.0, &lk_in)
    }

    /// The lock of the next reply, which is to a getlk that succeeded. fuse_lk_out is its
    /// first and last byte, its type and its process
    fn lock_out(kernel: &mut UnixStream) -> (u64, u64, i32, u32) {
        let (error, lk_out) = reply(kernel);
        assert_eq!(error, 0);
        assert_eq!(lk_out.len(), size_of::<fuse_abi::fuse_lk_out>());
        let long = |at: usize| u64::from_ne_bytes(lk_out[at..at + 8].try_into().unwrap());
        let typ = i32::from_ne_bytes(lk_out[16..20].try_into().unwrap());
        let pid = u32::from_ne_bytes(lk_out[20..24].try_into().unwrap());
        (long(0), long(8), typ, pid)
    }

    /// Two 32-bit fields that share a word of a request's arguments
    fn pair(first: u32, second: u32) -> u64 {
        let bytes = [first.to_ne_bytes(), second.to_ne_bytes()].concat();
        u64::from_ne_bytes(bytes.try_into().unwrap())
    }

    /// The names of two extended attributes, each with the NUL that ends it in a request
    const NAME: &[u8; 8] = b"user.kv\0";
    const OTHER_NAME: &[u8; 8] = b"user.b2\0";

    /// A setxattr: fuse_setxattr_in is the length of the value and the flags, to which macOS
    /// adds a position, and the name and the value follow it
    fn setxattr_request(
        ino: INodeNo,
        name: &[u8; 8],
        value: &[u8; 8],
        flags: XattrFlags,
    ) -> AlignedRequest {
        let mut words = vec![pair(value.len() as u32, flags.bits() as u32)];
        if cfg!(target_os = "macos") {
            words.push(0);
        }
        words.extend([u64::from_ne_bytes(*name), u64::from_ne_bytes(*value)]);
        raw_request(fuse_opcode::FUSE_SETXATTR, ino.0, &words)
    }

    /// A getxattr of `name`, or a listxattr without one, to be answered with up to `size`
    /// bytes: fuse_getxattr_in is that size, to which macOS adds a position, and the name
    /// follows it
    fn getxattr_request(ino: INodeNo, name: Option<&[u8; 8]>, size: u32) -> AlignedRequest {
        let mut words = vec![pair(size, 0)];
        if cfg!(target_os = "macos") {
            words.push(0);
        }
        let opcode = match name {
            Some(name) => {
                words.push(u64::from_ne_bytes(*name));
                fuse_opcode::FUSE_GETXATTR
            }
            None => fuse_opcode::FUSE_LISTXATTR,
        };
        raw_request(opcode, ino.0, &words)
    }

    /// A removexattr, which is the name alone
    fn removexattr_request(ino: INodeNo, name: &[u8; 8]) -> AlignedRequest {
        let name = [u64::from_ne_bytes(*name)];
        raw_request(fuse_opcode::FUSE_REMOVEXATTR, ino.0, &name)
    }

    /// A connection to the kernel, and the kernel's end of it
    fn connection() -> (Channel, UnixStream) {
        let (kernel, device) = UnixStream::pair().unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let ch = Channel::new(Arc::new(DevFuse::new(File::from(OwnedFd::from(device)))));
        (ch, kernel)
    }

    /// The adapter that a test serves `fs` through, unless it names one: on a tokio runtime
    /// where fuser has the feature, and on the session threads otherwise, so that the tests
    /// of the two builds cover the two
    #[cfg(feature = "tokio")]
    fn adapter<T: AsyncFilesystem>(fs: T) -> AsyncAdapter<T> {
        AsyncAdapter::with_own_runtime(fs)
    }

    /// The adapter of the tests where fuser has no `tokio` feature: see the other `adapter`
    #[cfg(not(feature = "tokio"))]
    fn adapter<T: AsyncFilesystem>(fs: T) -> AsyncAdapter<T> {
        AsyncAdapter::on_session_threads(fs)
    }

    /// A session that serves `fs`, if the kernel's FUSE_INIT led to one, and the kernel's end
    /// of its connection, where FUSE_INIT is answered
    fn handshake<T: AsyncFilesystem>(fs: T) -> (io::Result<Session<AsyncAdapter<T>>>, UnixStream) {
        handshake_with(adapter(fs))
    }

    /// As `handshake`, for a filesystem that is in its adapter already
    fn handshake_with<T: AsyncFilesystem>(
        adapter: AsyncAdapter<T>,
    ) -> (io::Result<Session<AsyncAdapter<T>>>, UnixStream) {
        let (ch, mut kernel) = connection();
        // fuse_init_in is the kernel's version, then its readahead and what it offers
        let version = pair(
            fuse_abi::FUSE_KERNEL_VERSION,
            fuse_abi::FUSE_KERNEL_MINOR_VERSION,
        );
        let offer = pair(0, OFFERED.bits() as u32);
        let init = raw_request(fuse_opcode::FUSE_INIT, 0, &[version, offer]);
        kernel.write_all(&init.0[..56]).unwrap();
        let session = Session::from_channel(adapter, ch, SessionACL::All, Config::default());
        (session, kernel)
    }

    /// The capabilities in the next reply, which is to a FUSE_INIT that succeeded
    fn negotiated(kernel: &mut UnixStream) -> InitFlags {
        let (error, init_out) = reply(kernel);
        assert_eq!(error, 0);
        // fuse_init_out is the version, the readahead, and then the capabilities
        let flags = u32::from_ne_bytes(init_out[12..16].try_into().unwrap());
        InitFlags::from_bits_retain(flags.into())
    }

    /// An event loop that serves `fs`, and the kernel's end of its connection
    fn event_loop<T: AsyncFilesystem>(fs: T) -> (SessionEventLoop<AsyncAdapter<T>>, UnixStream) {
        event_loop_with(adapter(fs))
    }

    /// As `event_loop`, for a filesystem that is in its adapter already
    fn event_loop_with<T: AsyncFilesystem>(
        adapter: AsyncAdapter<T>,
    ) -> (SessionEventLoop<AsyncAdapter<T>>, UnixStream) {
        let (ch, kernel) = connection();
        let se = SessionEventLoop {
            thread_name: "test".to_string(),
            // The second is the event loop of `dispatch_apart`
            in_flight: Arc::new(InFlight::new([ch.sender(), ch.sender()])),
            index: 0,
            ch,
            filesystem: Arc::new(FilesystemHolder::new(adapter)),
            allowed: SessionACL::All,
            session_owner: nix::unistd::Uid::from_raw(0),
            negotiated: InitFlags::empty(),
            kernel_capabilities: InitFlags::empty(),
            kernel_abi: None,
        };
        (se, kernel)
    }

    fn dispatch<T: AsyncFilesystem>(
        se: &SessionEventLoop<AsyncAdapter<T>>,
        request: AlignedRequest,
    ) {
        let len = u32::from_ne_bytes(request.0[0..4].try_into().unwrap()) as usize;
        RequestWithSender::new(se.ch.sender(), &request.0[..len], se.negotiated)
            .unwrap()
            .dispatch(se);
    }

    /// Passes `request` on from a second event loop of the session of `se`, on a thread of
    /// its own, as a session with two threads would. For a request whose method waits: on the
    /// session threads the handler of a request runs its method, and so returns only once the
    /// method has. The thread ends when the handler has returned
    fn dispatch_apart<T: AsyncFilesystem>(
        se: &SessionEventLoop<AsyncAdapter<T>>,
        request: AlignedRequest,
    ) -> thread::JoinHandle<()> {
        let apart = SessionEventLoop {
            thread_name: "test-apart".to_string(),
            in_flight: se.in_flight.clone(),
            index: 1,
            ch: se.ch.clone(),
            filesystem: se.filesystem.clone(),
            allowed: SessionACL::All,
            session_owner: se.session_owner,
            negotiated: se.negotiated,
            kernel_capabilities: se.kernel_capabilities,
            kernel_abi: None,
        };
        thread::spawn(move || dispatch(&apart, request))
    }

    /// The next reply: its error, as an errno or 0, and what follows its header
    fn reply(kernel: &mut UnixStream) -> (i32, Vec<u8>) {
        let mut header = [0; 16];
        kernel.read_exact(&mut header).unwrap();
        let len = u32::from_ne_bytes(header[0..4].try_into().unwrap()) as usize;
        let error = i32::from_ne_bytes(header[4..8].try_into().unwrap());
        let mut body = vec![0; len - header.len()];
        kernel.read_exact(&mut body).unwrap();
        (-error, body)
    }

    /// No request is answered for a while: long enough for one that was interrupted, and is
    /// dropped for it, to be
    fn assert_unanswered(kernel: &mut UnixStream) {
        kernel
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let unanswered = kernel.read(&mut [0; 16]).unwrap_err();
        assert!(matches!(
            unanswered.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        kernel
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
    }

    /// The counts and then the sizes of the next reply, which is to a statfs that succeeded
    fn statfs_out(kernel: &mut UnixStream) -> ([u64; 5], [u32; 3]) {
        let (error, body) = reply(kernel);
        assert_eq!(error, 0);
        // fuse_kstatfs is blocks, bfree, bavail, files and ffree, then bsize, namelen and
        // frsize
        let count = |i: usize| u64::from_ne_bytes(body[8 * i..8 * i + 8].try_into().unwrap());
        let size = |i: usize| u32::from_ne_bytes(body[40 + 4 * i..44 + 4 * i].try_into().unwrap());
        (std::array::from_fn(count), std::array::from_fn(size))
    }

    /// The handle and flags of the next reply, which is to an open that succeeded
    fn opened(kernel: &mut UnixStream) -> (FileHandle, FopenFlags) {
        let (error, body) = reply(kernel);
        assert_eq!(error, 0);
        let handle = u64::from_ne_bytes(body[0..8].try_into().unwrap());
        let flags = u32::from_ne_bytes(body[8..12].try_into().unwrap());
        (FileHandle(handle), FopenFlags::from_bits_retain(flags))
    }

    /// What a fuse_open_out holds: the handle, the flags, and the id of the backing file,
    /// which is 0 where there is none
    fn open_out(open_out: &[u8]) -> (FileHandle, FopenFlags, u32) {
        let handle = u64::from_ne_bytes(open_out[0..8].try_into().unwrap());
        let flags = u32::from_ne_bytes(open_out[8..12].try_into().unwrap());
        let backing_id = u32::from_ne_bytes(open_out[12..16].try_into().unwrap());
        let flags = FopenFlags::from_bits_retain(flags);
        (FileHandle(handle), flags, backing_id)
    }

    /// The entry that a reply starts with: its inode and generation, and how long the kernel
    /// may cache the attributes and the entry
    fn entry(entry_out: &[u8]) -> (INodeNo, Generation, Duration, Duration) {
        // fuse_entry_out is the inode and its generation, then the seconds of the entry's
        // time and of the attributes', and then the nanoseconds of each
        let seconds = |at: usize| u64::from_ne_bytes(entry_out[at..at + 8].try_into().unwrap());
        let nanos = |at: usize| u32::from_ne_bytes(entry_out[at..at + 4].try_into().unwrap());
        let entry_ttl = Duration::new(seconds(16), nanos(32));
        let attr_ttl = Duration::new(seconds(24), nanos(36));
        let generation = Generation(seconds(8));
        (INodeNo(seconds(0)), generation, attr_ttl, entry_ttl)
    }

    /// How long the next reply, which is to a lookup that succeeded, lets the kernel cache
    /// the attributes and the entry
    fn cached_for(kernel: &mut UnixStream) -> (Duration, Duration) {
        let (error, entry_out) = reply(kernel);
        assert_eq!(error, 0);
        let (_, _, attr_ttl, entry_ttl) = entry(&entry_out);
        (attr_ttl, entry_ttl)
    }

    /// The kernel's two ways to forget both reach the one method, the first as a batch of one
    #[test]
    fn single_and_batched_forgets_reach_forget() {
        let (sender, forgotten) = mpsc::channel();
        let (se, _kernel) = event_loop(ForgetRecorder(sender));
        let forgotten = || forgotten.recv_timeout(Duration::from_secs(10)).unwrap();

        // fuse_forget_in is the count alone, the inode being the header's
        dispatch(&se, raw_request(fuse_opcode::FUSE_FORGET, 7, &[3]));
        assert_eq!(forgotten(), [(INodeNo(7), 3)]);

        // fuse_batch_forget_in is how many there are and padding
        let batch = [pair(2, 0), 8, 1, 9, 5];
        dispatch(&se, raw_request(fuse_opcode::FUSE_BATCH_FORGET, 0, &batch));
        assert_eq!(forgotten(), [(INodeNo(8), 1), (INodeNo(9), 5)]);
    }

    /// What the kernel asks reaches the filesystem, and what that answers reaches the kernel
    #[test]
    fn opens_and_releases_reach_the_filesystem() {
        const FLUSH_AND_UNLOCK: u32 = 3;
        let (sender, calls) = mpsc::channel();
        let (se, mut kernel) = event_loop(HandleRecorder(sender));
        let called = || calls.recv_timeout(Duration::from_secs(10)).unwrap();
        let rdwr = OpenFlags(libc::O_RDWR);
        let directory = OpenFlags(libc::O_DIRECTORY);

        // fuse_open_in is the flags of open(2), and those of the request
        let open_in = [pair(rdwr.0 as u32, 0)];
        dispatch(&se, raw_request(fuse_opcode::FUSE_OPEN, 5, &open_in));
        assert_eq!(called(), Call::Open(INodeNo(5), rdwr, false));
        assert_eq!(
            opened(&mut kernel),
            (FILE_HANDLE, FopenFlags::FOPEN_DIRECT_IO)
        );

        dispatch(
            &se,
            raw_request(fuse_opcode::FUSE_OPEN, REFUSED.0, &open_in),
        );
        assert_eq!(called(), Call::Open(REFUSED, rdwr, false));
        assert_eq!(reply(&mut kernel), (libc::EACCES, vec![]));

        // fuse_release_in is the handle, both kinds of flags, and the lock owner
        let release_in = [FILE_HANDLE.0, pair(rdwr.0 as u32, FLUSH_AND_UNLOCK), 77];
        dispatch(&se, raw_request(fuse_opcode::FUSE_RELEASE, 5, &release_in));
        assert_eq!(
            called(),
            Call::Release(INodeNo(5), FILE_HANDLE, rdwr, Some(LockOwner(77)), true)
        );
        assert_eq!(reply(&mut kernel), (0, vec![]));

        let open_in = [pair(directory.0 as u32, 0)];
        dispatch(&se, raw_request(fuse_opcode::FUSE_OPENDIR, 6, &open_in));
        assert_eq!(called(), Call::OpenDir(INodeNo(6), directory));
        assert_eq!(
            opened(&mut kernel),
            (DIR_HANDLE, FopenFlags::FOPEN_CACHE_DIR)
        );

        let release_in = [DIR_HANDLE.0, pair(directory.0 as u32, 0), 0];
        dispatch(
            &se,
            raw_request(fuse_opcode::FUSE_RELEASEDIR, 6, &release_in),
        );
        assert_eq!(
            called(),
            Call::ReleaseDir(INodeNo(6), DIR_HANDLE, directory)
        );
        assert_eq!(reply(&mut kernel), (libc::EIO, vec![]));
    }

    /// A filesystem that has none of these methods opens everything with handle 0, as one
    /// without `Filesystem::open` does
    #[test]
    fn opens_and_releases_succeed_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let nothing = (FileHandle(0), FopenFlags::empty());

        dispatch(&se, raw_request(fuse_opcode::FUSE_OPEN, 5, &[0]));
        assert_eq!(opened(&mut kernel), nothing);
        dispatch(&se, raw_request(fuse_opcode::FUSE_RELEASE, 5, &[0, 0, 0]));
        assert_eq!(reply(&mut kernel), (0, vec![]));
        dispatch(&se, raw_request(fuse_opcode::FUSE_OPENDIR, 6, &[0]));
        assert_eq!(opened(&mut kernel), nothing);
        dispatch(
            &se,
            raw_request(fuse_opcode::FUSE_RELEASEDIR, 6, &[0, 0, 0]),
        );
        assert_eq!(reply(&mut kernel), (0, vec![]));
    }

    /// A filesystem need not implement what it has no use for: the kernel is told that it
    /// does not, as by a `Filesystem` without the method
    #[test]
    fn what_is_not_implemented_is_answered_enosys() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |request| {
            dispatch(&se, request);
            reply(&mut kernel)
        };
        let not_implemented = (libc::ENOSYS, vec![]);

        // What follows the header of a lookup is the name
        let name = u64::from_ne_bytes(*b"name\0\0\0\0");
        let lookup = raw_request(fuse_opcode::FUSE_LOOKUP, 1, &[name]);
        assert_eq!(answer(lookup), not_implemented);
        assert_eq!(answer(getattr_request(INodeNo(2))), not_implemented);
        // fuse_read_in, which all three have, is a handle, an offset, a size and flags, then
        // a lock owner and more flags
        let read_in = [0, 0, pair(4096, 0), 0, 0];
        let read = raw_request(fuse_opcode::FUSE_READ, 2, &read_in);
        assert_eq!(answer(read), not_implemented);
        let readdir = raw_request(fuse_opcode::FUSE_READDIR, 1, &read_in);
        assert_eq!(answer(readdir), not_implemented);
        let readdirplus = raw_request(fuse_opcode::FUSE_READDIRPLUS, 1, &read_in);
        assert_eq!(answer(readdirplus), not_implemented);
        let readlink = raw_request(fuse_opcode::FUSE_READLINK, 2, &[]);
        assert_eq!(answer(readlink), not_implemented);
        // fuse_access_in is the mask and padding
        let access_in = [pair(libc::R_OK as u32, 0)];
        let access = raw_request(fuse_opcode::FUSE_ACCESS, 2, &access_in);
        assert_eq!(answer(access), not_implemented);
        let setattr = setattr_request(INodeNo(2), FattrFlags::FATTR_SIZE);
        assert_eq!(answer(setattr), not_implemented);
    }

    /// The attributes of a lookup are cached for one time and its entry for another
    #[test]
    fn the_attributes_and_the_entry_of_a_lookup_are_cached_for_their_own_times() {
        let (se, mut kernel) = event_loop(Finder);

        // What follows the header of a lookup is the name
        let name = u64::from_ne_bytes(*b"name\0\0\0\0");
        dispatch(&se, raw_request(fuse_opcode::FUSE_LOOKUP, 1, &[name]));
        assert_eq!(cached_for(&mut kernel), (ATTR_TTL, ENTRY_TTL));
    }

    /// A setattr reaches the filesystem with the changes that the kernel marked as ones to
    /// make, and no others, and the kernel is answered with the attributes that the file
    /// then has, or with why they were not changed
    #[test]
    fn setattr_is_given_the_changes_to_make() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Setter(sender));
        let ino = INodeNo(6);
        let mut asked = |ino: INodeNo, valid: FattrFlags| {
            dispatch(&se, setattr_request(ino, valid));
            let asked = asked.recv_timeout(Duration::from_secs(10)).unwrap();
            (asked, reply(&mut kernel))
        };
        let at = |seconds, nanos| UNIX_EPOCH + Duration::new(seconds, nanos);

        // Everything that every kernel can ask to change, of an open file
        let all = FattrFlags::FATTR_MODE
            | FattrFlags::FATTR_UID
            | FattrFlags::FATTR_GID
            | FattrFlags::FATTR_SIZE
            | FattrFlags::FATTR_ATIME
            | FattrFlags::FATTR_MTIME
            | FattrFlags::FATTR_CTIME
            | FattrFlags::FATTR_FH
            | FattrFlags::FATTR_KILL_SUIDGID;
        let changes = SetAttr {
            mode: Some(Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP),
            uid: Some(1000),
            gid: Some(100),
            size: Some(4096),
            atime: Some(TimeOrNow::SpecificTime(at(5, 50))),
            mtime: Some(TimeOrNow::SpecificTime(at(6, 60))),
            ctime: Some(at(7, 70)),
            ..SetAttr::default()
        };
        let (given, (error, attr_out)) = asked(ino, all);
        assert_eq!(given, (ino, changes, Some(FILE_HANDLE), true));
        // fuse_attr_out is how long the attributes are valid, in seconds and then
        // nanoseconds, and after padding the attributes, inode first
        assert_eq!(error, 0);
        let seconds = u64::from_ne_bytes(attr_out[0..8].try_into().unwrap());
        let nanos = u32::from_ne_bytes(attr_out[8..12].try_into().unwrap());
        assert_eq!(Duration::new(seconds, nanos), ATTR_TTL);
        assert_eq!(attr_out[16..24], ANSWER.ino.0.to_ne_bytes());

        // A time to be set to the present has no value
        let now = FattrFlags::FATTR_ATIME
            | FattrFlags::FATTR_ATIME_NOW
            | FattrFlags::FATTR_MTIME
            | FattrFlags::FATTR_MTIME_NOW;
        let changes = SetAttr {
            atime: Some(TimeOrNow::Now),
            mtime: Some(TimeOrNow::Now),
            ..SetAttr::default()
        };
        let (given, _) = asked(ino, now);
        assert_eq!(given, (ino, changes, None, false));

        // What the kernel did not mark is not a change, whatever its field holds
        let changes = SetAttr {
            size: Some(4096),
            ..SetAttr::default()
        };
        let (given, _) = asked(ino, FattrFlags::FATTR_SIZE);
        assert_eq!(given, (ino, changes, None, false));
        let (given, _) = asked(ino, FattrFlags::empty());
        assert_eq!(given, (ino, SetAttr::default(), None, false));

        // What is not changed is answered with the error
        let (_, answer) = asked(READ_ONLY, FattrFlags::FATTR_MODE);
        assert_eq!(answer, (libc::EROFS, vec![]));
    }

    /// A statx reaches its method with the handle of the file, if the kernel sent one, and
    /// with what was asked for. The kernel is answered with the attributes, among them when
    /// the file was made, and with how long it may cache them
    #[test]
    fn statx_is_answered_with_when_a_file_was_made() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Extender(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        let ino = INodeNo(6);
        let all = StatxMask::BASIC_STATS | StatxMask::BTIME;

        // fuse_statx_in is the flags of the request, the first of which is that a handle
        // follows, then the handle, the flags of statx(2) and what was asked for
        let statx_in = [pair(1, 0), FILE_HANDLE.0, pair(0, all.bits())];
        dispatch(&se, raw_request(fuse_opcode::FUSE_STATX, ino.0, &statx_in));
        assert_eq!(asked(), Extended::Statx(ino, Some(FILE_HANDLE), all));
        let (error, statx_out) = reply(&mut kernel);
        assert_eq!(error, 0);
        assert_eq!(statx_out.len(), size_of::<fuse_abi::fuse_statx_out>());
        let long = |at: usize| u64::from_ne_bytes(statx_out[at..at + 8].try_into().unwrap());
        let int = |at: usize| u32::from_ne_bytes(statx_out[at..at + 4].try_into().unwrap());
        // fuse_statx_out is how long the attributes may be cached, and then a struct statx,
        // which begins with which of its fields are filled in
        let cached_for = Duration::new(
            long(offset_of!(fuse_abi::fuse_statx_out, attr_valid)),
            int(offset_of!(fuse_abi::fuse_statx_out, attr_valid_nsec)),
        );
        assert_eq!(cached_for, ATTR_TTL);
        assert_eq!(
            int(offset_of!(fuse_abi::fuse_statx_out, stat.mask)),
            all.bits()
        );
        let described = INodeNo(long(offset_of!(fuse_abi::fuse_statx_out, stat.ino)));
        assert_eq!(described, ANSWER.ino);
        let born = offset_of!(fuse_abi::fuse_statx_out, stat.btime);
        assert_eq!(Duration::new(long(born), int(born + 8)), BORN);

        // A handle counts only where the request says that there is one
        let statx_in = [0, FILE_HANDLE.0, pair(0, StatxMask::BTIME.bits())];
        dispatch(&se, raw_request(fuse_opcode::FUSE_STATX, ino.0, &statx_in));
        assert_eq!(asked(), Extended::Statx(ino, None, StatxMask::BTIME));
        assert_eq!(reply(&mut kernel).0, 0);

        // What is not described is answered with the error
        dispatch(&se, raw_request(fuse_opcode::FUSE_STATX, BROKEN.0, &[0; 3]));
        assert_eq!(reply(&mut kernel), (libc::EIO, vec![]));
    }

    /// A file without a name is made as one with a name is: `tmpfile` is given what
    /// `create` is but a name, and the kernel is answered with the entry of what was made
    /// and with the open file. A syncfs reaches its method too
    #[test]
    fn tmpfile_and_syncfs_reach_the_filesystem() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Extender(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        let parent = INodeNo(7);
        let mode = |bits| Mode::from_bits(bits).unwrap();

        // The request is that of a create: fuse_create_in and a name, which is not one for
        // the file to have. The kernel sends "/"
        let no_name = u64::from_ne_bytes(*b"/\0\0\0\0\0\0\0");
        let flags = OpenFlags(libc::O_RDWR | libc::O_EXCL);
        let tmpfile_in = [pair(flags.0 as u32, 0o100_600), pair(0o002, 1), no_name];
        let tmpfile = raw_request(fuse_opcode::FUSE_TMPFILE, parent.0, &tmpfile_in);
        dispatch(&se, by_owner(tmpfile));
        let (rw, umask) = (mode(0o600), mode(0o002));
        let file = Extended::TmpFile(parent, rw, umask, flags, true, OWNER);
        assert_eq!(asked(), file);
        let (error, created) = reply(&mut kernel);
        let answer = (ANSWER.ino, Generation(5), ATTR_TTL, ENTRY_TTL);
        assert_eq!((error, entry(&created)), (0, answer));
        // The open file follows the entry: fuse_open_out is its handle and its flags
        let open_out = &created[size_of::<fuse_abi::fuse_entry_out>()..];
        let handle = FileHandle(u64::from_ne_bytes(open_out[0..8].try_into().unwrap()));
        let open_flags = u32::from_ne_bytes(open_out[8..12].try_into().unwrap());
        assert_eq!(handle, FILE_HANDLE);
        assert_eq!(open_flags, FopenFlags::FOPEN_DIRECT_IO.bits());

        // fuse_syncfs_in is nothing but padding
        dispatch(&se, raw_request(fuse_opcode::FUSE_SYNCFS, 1, &[0]));
        assert_eq!(asked(), Extended::SyncFs(INodeNo::ROOT));
        assert_eq!(reply(&mut kernel), (0, vec![]));

        // What is not done is answered with the error
        let tmpfile = raw_request(fuse_opcode::FUSE_TMPFILE, BROKEN.0, &[0, 0, no_name]);
        dispatch(&se, tmpfile);
        assert_eq!(reply(&mut kernel), (libc::EIO, vec![]));
        dispatch(&se, raw_request(fuse_opcode::FUSE_SYNCFS, BROKEN.0, &[0]));
        assert_eq!(reply(&mut kernel), (libc::EIO, vec![]));
    }

    /// A filesystem without the methods answers as a `Filesystem` without them does, which
    /// the kernel takes to mean that it is not to ask again
    #[test]
    fn statx_tmpfile_and_syncfs_are_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |opcode, arguments: &[u64]| {
            dispatch(&se, raw_request(opcode, 1, arguments));
            reply(&mut kernel)
        };
        let not_implemented = (libc::ENOSYS, vec![]);

        let statx = answer(fuse_opcode::FUSE_STATX, &[0; 3]);
        assert_eq!(statx, not_implemented);
        let no_name = u64::from_ne_bytes(*b"/\0\0\0\0\0\0\0");
        let tmpfile = answer(fuse_opcode::FUSE_TMPFILE, &[0, 0, no_name]);
        assert_eq!(tmpfile, not_implemented);
        let syncfs = answer(fuse_opcode::FUSE_SYNCFS, &[0]);
        assert_eq!(syncfs, not_implemented);
    }

    /// Each way to make an inode reaches its method with what the kernel sent, and the
    /// kernel is answered with the entry of what was made, or with why it was not
    #[test]
    fn mknod_mkdir_symlink_and_create_reach_the_filesystem() {
        let (sender, made) = mpsc::channel();
        let (se, mut kernel) = event_loop(Maker(sender));
        let made = || made.recv_timeout(Duration::from_secs(10)).unwrap();
        let (parent, name) = (INodeNo(7), u64::from_ne_bytes(*NEW));
        let new = || OsString::from("new.txt");
        let answer = (ANSWER.ino, Generation(5), ATTR_TTL, ENTRY_TTL);
        let mode = |bits| Mode::from_bits(bits).unwrap();

        // fuse_mknod_in is the mode and the device, and then the umask. The mode is that of
        // a fifo, S_IFIFO, with its permissions
        let mknod_in = [pair(0o010_640, 0x0801), pair(0o027, 0), name];
        let mknod = raw_request(fuse_opcode::FUSE_MKNOD, parent.0, &mknod_in);
        dispatch(&se, by_owner(mknod));
        let (fifo, rw_r) = (FileType::NamedPipe, mode(0o640));
        assert_eq!(rw_r, Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP);
        let node = Made::Node(parent, new(), fifo, rw_r, mode(0o027), 0x0801, OWNER);
        assert_eq!(made(), node);
        let (error, entry_out) = reply(&mut kernel);
        assert_eq!((error, entry(&entry_out)), (0, answer));

        // fuse_mkdir_in is the mode and the umask. The type of file that a mode can hold,
        // here that of a directory, S_IFDIR, is none of its permissions
        let mkdir_in = [pair(0o041_750, 0o022), name];
        let mkdir = raw_request(fuse_opcode::FUSE_MKDIR, parent.0, &mkdir_in);
        dispatch(&se, by_owner(mkdir));
        let dir = Made::Dir(parent, new(), mode(0o1750), mode(0o022), OWNER);
        assert_eq!(made(), dir);
        let (error, entry_out) = reply(&mut kernel);
        assert_eq!((error, entry(&entry_out)), (0, answer));

        // A symlink is the name of the link and then where it leads
        let symlink_in = [name, u64::from_ne_bytes(*b"to/here\0")];
        let symlink = raw_request(fuse_opcode::FUSE_SYMLINK, parent.0, &symlink_in);
        dispatch(&se, by_owner(symlink));
        let link = Made::Link(parent, new(), PathBuf::from("to/here"), OWNER);
        assert_eq!(made(), link);
        let (error, entry_out) = reply(&mut kernel);
        assert_eq!((error, entry(&entry_out)), (0, answer));

        // fuse_create_in is the flags of open(2) and the mode, which is that of a regular
        // file, S_IFREG, then the umask and the flags of the request, the first of which is
        // to clear the suid and sgid bits
        let flags = OpenFlags(libc::O_WRONLY | libc::O_EXCL);
        let create_in = [pair(flags.0 as u32, 0o100_600), pair(0o002, 1), name];
        let create = raw_request(fuse_opcode::FUSE_CREATE, parent.0, &create_in);
        dispatch(&se, by_owner(create));
        let (rw, umask) = (mode(0o600), mode(0o002));
        let file = Made::File(parent, new(), rw, umask, flags, true, OWNER);
        assert_eq!(made(), file);
        let (error, created) = reply(&mut kernel);
        assert_eq!((error, entry(&created)), (0, answer));
        // The open file follows the entry: fuse_open_out is its handle and its flags
        let open_out = &created[size_of::<fuse_abi::fuse_entry_out>()..];
        let handle = FileHandle(u64::from_ne_bytes(open_out[0..8].try_into().unwrap()));
        let open_flags = u32::from_ne_bytes(open_out[8..12].try_into().unwrap());
        assert_eq!(handle, FILE_HANDLE);
        assert_eq!(open_flags, FopenFlags::FOPEN_DIRECT_IO.bits());

        // What is not made is answered with the error
        let taken = u64::from_ne_bytes(*TAKEN);
        let mkdir = raw_request(fuse_opcode::FUSE_MKDIR, parent.0, &[0, taken]);
        dispatch(&se, mkdir);
        assert_eq!(reply(&mut kernel), (libc::EEXIST, vec![]));
        let create = raw_request(fuse_opcode::FUSE_CREATE, parent.0, &[0, 0, taken]);
        dispatch(&se, create);
        assert_eq!(reply(&mut kernel), (libc::EEXIST, vec![]));
    }

    /// Sends on the labels of each directory it is asked to make
    struct Labeller(mpsc::Sender<Vec<(OsString, Vec<u8>)>>);

    impl AsyncFilesystem for Labeller {
        async fn mkdir(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: &OsStr,
            _: Mode,
            _: Mode,
            _: Owner,
            security_contexts: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let labels = security_contexts
                .iter()
                .map(|context| (context.name.to_os_string(), context.value.to_vec()))
                .collect();
            self.0.send(labels).unwrap();
            Err(Errno::EEXIST)
        }
    }

    /// The labels of a new inode reach the filesystem, which runs after the buffer of the
    /// request they came in is reused
    #[test]
    fn security_contexts_reach_the_filesystem() {
        let (sender, labelled) = mpsc::channel();
        let (se, mut kernel) = event_loop(Labeller(sender));
        // fuse_mkdir_in and the name, then a security context extension: its header, which
        // counts one, a fuse_secctx with the length of the value, the name and the value
        let mkdir_in = [
            pair(0o040_755, 0o022),
            u64::from_ne_bytes(*NEW),
            pair(40, 1),
            pair(7, 0),
            u64::from_ne_bytes(*b"security"),
            u64::from_ne_bytes(*b".test\0ab"),
            u64::from_ne_bytes(*b"cdefg\0\0\0"),
        ];
        let mut mkdir = raw_request(fuse_opcode::FUSE_MKDIR, 7, &mkdir_in);
        mkdir.0[36..38].copy_from_slice(&5u16.to_ne_bytes()); // total_extlen
        dispatch(&se, mkdir);
        let labels = labelled.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(labels, [("security.test".into(), b"abcdefg".to_vec())]);
        assert_eq!(reply(&mut kernel), (libc::EEXIST, vec![]));
    }

    /// `mknod` is told the type of file that the mode of the request is of, and is not asked
    /// for one that there is none of
    #[test]
    fn mknod_is_given_the_type_of_file_to_make() {
        let (sender, made) = mpsc::channel();
        let (se, mut kernel) = event_loop(Maker(sender));
        // The type that `mknod` was given for a mode, or the error that the kernel was
        // answered with if it was not asked
        let mut asked_for = |mode: u32| {
            let mknod_in = [pair(mode, 0), 0, u64::from_ne_bytes(*NEW)];
            dispatch(&se, raw_request(fuse_opcode::FUSE_MKNOD, 1, &mknod_in));
            let (error, _) = reply(&mut kernel);
            match made.try_recv() {
                Ok(Made::Node(_, _, kind, mode, ..)) => Ok((kind, mode.bits())),
                _ => Err(error),
            }
        };

        let kinds = [
            (0o010_000, FileType::NamedPipe),
            (0o020_000, FileType::CharDevice),
            (0o040_000, FileType::Directory),
            (0o060_000, FileType::BlockDevice),
            (0o100_000, FileType::RegularFile),
            (0o120_000, FileType::Symlink),
            (0o140_000, FileType::Socket),
            // As mknod(2) takes a mode of no type
            (0, FileType::RegularFile),
        ];
        for (file_type, kind) in kinds {
            assert_eq!(asked_for(file_type | 0o4755), Ok((kind, 0o4755)));
        }
        assert_eq!(asked_for(0o030_644), Err(libc::EINVAL));
    }

    /// A filesystem without the methods makes nothing, as a `Filesystem` without them makes
    /// nothing
    #[test]
    fn making_an_inode_is_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |opcode, arguments: &[u64]| {
            dispatch(&se, raw_request(opcode, 1, arguments));
            reply(&mut kernel)
        };
        let name = u64::from_ne_bytes(*NEW);
        let not_implemented = (libc::ENOSYS, vec![]);

        let mknod = answer(fuse_opcode::FUSE_MKNOD, &[0, 0, name]);
        assert_eq!(mknod, not_implemented);
        let mkdir = answer(fuse_opcode::FUSE_MKDIR, &[0, name]);
        assert_eq!(mkdir, not_implemented);
        let create = answer(fuse_opcode::FUSE_CREATE, &[0, 0, name]);
        assert_eq!(create, not_implemented);
        // As symlink(2) fails where there are no symbolic links
        let symlink = answer(fuse_opcode::FUSE_SYMLINK, &[name, name]);
        assert_eq!(symlink, (libc::EPERM, vec![]));
    }

    /// Each change of the names of a directory reaches its method with what the kernel
    /// sent, and the kernel is answered that it was made, for a link with the entry that
    /// leads to the inode, or with why it was not made
    #[test]
    fn unlink_rmdir_rename_and_link_reach_the_filesystem() {
        let (sender, changed) = mpsc::channel();
        let (se, mut kernel) = event_loop(Changer(sender));
        let changed = || changed.recv_timeout(Duration::from_secs(10)).unwrap();
        let (parent, new_parent) = (INodeNo(7), INodeNo(9));
        let (name, renamed) = (u64::from_ne_bytes(*NEW), u64::from_ne_bytes(*RENAMED));
        let (new, to) = (|| OsString::from("new.txt"), || OsString::from("renamed"));
        let done = (0, vec![]);

        // An unlink and an rmdir are the name alone
        let unlink = raw_request(fuse_opcode::FUSE_UNLINK, parent.0, &[name]);
        dispatch(&se, unlink);
        assert_eq!(changed(), Change::Unlink(parent, new()));
        assert_eq!(reply(&mut kernel), done);
        let rmdir = raw_request(fuse_opcode::FUSE_RMDIR, parent.0, &[name]);
        dispatch(&se, rmdir);
        assert_eq!(changed(), Change::Rmdir(parent, new()));
        assert_eq!(reply(&mut kernel), done);

        // fuse_rename_in is the directory to rename into, and the two names follow it. It
        // has no flags, and whoever sent it owns nothing that it makes
        let rename_in = [new_parent.0, name, renamed];
        let rename = raw_request(fuse_opcode::FUSE_RENAME, parent.0, &rename_in);
        dispatch(&se, by_owner(rename));
        let no_flags = RenameFlags::empty();
        let plain = Change::Rename(parent, new(), new_parent, to(), no_flags, None);
        assert_eq!(changed(), plain);
        assert_eq!(reply(&mut kernel), done);

        // fuse_rename2_in has flags after the directory, the first of which is not to take
        // the place of what has the name already
        let no_replace = RenameFlags::from_bits_retain(1);
        let rename2_in = [new_parent.0, pair(no_replace.bits(), 0), name, renamed];
        let rename2 = raw_request(fuse_opcode::FUSE_RENAME2, parent.0, &rename2_in);
        dispatch(&se, by_owner(rename2));
        let flagged = Change::Rename(parent, new(), new_parent, to(), no_replace, None);
        assert_eq!(changed(), flagged);
        assert_eq!(reply(&mut kernel), done);

        // fuse_link_in is the inode to link to, and the request is for the directory that
        // the link is made in
        let ino = INodeNo(21);
        let link = raw_request(fuse_opcode::FUSE_LINK, new_parent.0, &[ino.0, name]);
        dispatch(&se, link);
        assert_eq!(changed(), Change::Link(ino, new_parent, new()));
        let (error, entry_out) = reply(&mut kernel);
        let answer = (ANSWER.ino, Generation(5), ATTR_TTL, ENTRY_TTL);
        assert_eq!((error, entry(&entry_out)), (0, answer));

        // What is not changed is answered with the error
        let taken = u64::from_ne_bytes(*TAKEN);
        let busy = (libc::EBUSY, vec![]);
        let requests = [
            raw_request(fuse_opcode::FUSE_UNLINK, parent.0, &[taken]),
            raw_request(fuse_opcode::FUSE_RMDIR, parent.0, &[taken]),
            raw_request(
                fuse_opcode::FUSE_RENAME,
                parent.0,
                &[new_parent.0, name, taken],
            ),
            raw_request(fuse_opcode::FUSE_LINK, new_parent.0, &[ino.0, taken]),
        ];
        for request in requests {
            dispatch(&se, request);
            assert_eq!(reply(&mut kernel), busy);
        }
    }

    /// A rename that leaves a whiteout behind makes an inode, so it is told who owns it:
    /// whoever the request names
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rename_that_leaves_a_whiteout_is_given_its_owner() {
        let (sender, changed) = mpsc::channel();
        let (se, mut kernel) = event_loop(Changer(sender));
        let (parent, new_parent) = (INodeNo(7), INodeNo(9));
        let (name, renamed) = (u64::from_ne_bytes(*NEW), u64::from_ne_bytes(*RENAMED));

        let whiteout = RenameFlags::RENAME_WHITEOUT;
        let rename2_in = [new_parent.0, pair(whiteout.bits(), 0), name, renamed];
        let rename2 = raw_request(fuse_opcode::FUSE_RENAME2, parent.0, &rename2_in);
        dispatch(&se, by_owner(rename2));
        let (from, to) = (OsString::from("new.txt"), OsString::from("renamed"));
        let rename = Change::Rename(parent, from, new_parent, to, whiteout, Some(OWNER));
        assert_eq!(changed.recv_timeout(Duration::from_secs(10)), Ok(rename));
        assert_eq!(reply(&mut kernel), (0, vec![]));
    }

    /// A filesystem without the methods changes no names, as a `Filesystem` without them
    /// changes none
    #[test]
    fn changing_names_is_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |opcode, arguments: &[u64]| {
            dispatch(&se, raw_request(opcode, 1, arguments));
            reply(&mut kernel)
        };
        let name = u64::from_ne_bytes(*NEW);
        let not_implemented = (libc::ENOSYS, vec![]);

        let unlink = answer(fuse_opcode::FUSE_UNLINK, &[name]);
        assert_eq!(unlink, not_implemented);
        let rmdir = answer(fuse_opcode::FUSE_RMDIR, &[name]);
        assert_eq!(rmdir, not_implemented);
        let rename = answer(fuse_opcode::FUSE_RENAME, &[1, name, name]);
        assert_eq!(rename, not_implemented);
        let rename2 = answer(fuse_opcode::FUSE_RENAME2, &[1, 0, name, name]);
        assert_eq!(rename2, not_implemented);
        // As link(2) fails where there are no hard links
        let link = answer(fuse_opcode::FUSE_LINK, &[2, name]);
        assert_eq!(link, (libc::EPERM, vec![]));
    }

    /// The kernel is answered with the bytes of what `read` responds with, which is dropped
    /// once it has been
    #[test]
    fn a_read_is_answered_from_what_holds_the_bytes() {
        let (events, received) = mpsc::channel();
        let (se, mut kernel) = event_loop(Reader(events));

        // fuse_read_in is a handle, an offset, a size and flags, then a lock owner and more
        // flags
        let read_in = [0, 11, pair(4, 0), 0, 0];
        dispatch(&se, raw_request(fuse_opcode::FUSE_READ, 2, &read_in));
        assert_eq!(reply(&mut kernel), (0, b"a fi".to_vec()));
        let dropped = received.recv_timeout(Duration::from_secs(10));
        assert_eq!(dropped, Ok(Event::Dropped));
    }

    /// A `read` may respond with more bytes than were asked for. The kernel is answered with
    /// as many as it asked for, as it refuses a longer reply
    #[test]
    fn a_read_is_answered_with_no_more_than_was_asked_for() {
        let (se, mut kernel) = event_loop(Lender(CONTENT.into()));
        let mut read = |offset, size| {
            // fuse_read_in is a handle, an offset, a size and flags, then a lock owner and
            // more flags
            let read_in = [0, offset, pair(size, 0), 0, 0];
            dispatch(&se, raw_request(fuse_opcode::FUSE_READ, 2, &read_in));
            reply(&mut kernel)
        };

        assert_eq!(read(11, 4), (0, b"a fi".to_vec()));
        // Less is left of the file than was asked for
        assert_eq!(read(11, 4096), (0, b"a file".to_vec()));
        assert_eq!(read(11, 0), (0, vec![]));
    }

    /// A write, a flush and the two kinds of fsync reach their methods with what the kernel
    /// sent, and the kernel is answered with how much was written, that the rest was done,
    /// or why it was not
    #[test]
    fn write_flush_and_fsync_reach_the_filesystem() {
        let (sender, stored) = mpsc::channel();
        let (se, mut kernel) = event_loop(Storer(sender));
        let stored = || stored.recv_timeout(Duration::from_secs(10)).unwrap();
        let (ino, handle, lock_owner) = (INodeNo(6), FILE_HANDLE.0, LockOwner(77));
        let done = (0, vec![]);

        // fuse_write_in is the handle and the offset, the length of the data and the flags
        // of the write, a lock owner, and the flags of the open file. The data follows it
        let cached = WriteFlags::FUSE_WRITE_CACHE;
        let flags = OpenFlags(libc::O_WRONLY | libc::O_APPEND);
        let data = b"8 bytes.";
        let write_in = |ino: INodeNo, write_flags: WriteFlags| {
            let sizes = pair(data.len() as u32, write_flags.bits());
            let data = u64::from_ne_bytes(*data);
            let write_in = [
                handle,
                4096,
                sizes,
                lock_owner.0,
                pair(flags.0 as u32, 0),
                data,
            ];
            raw_request(fuse_opcode::FUSE_WRITE, ino.0, &write_in)
        };
        dispatch(&se, write_in(ino, cached));
        let write = Stored::Write(ino, FILE_HANDLE, 4096, data.to_vec(), cached, flags, None);
        assert_eq!(stored(), write);
        // fuse_write_out is how much was written
        let written = pair(WRITTEN, 0).to_ne_bytes().to_vec();
        assert_eq!(reply(&mut kernel), (0, written.clone()));

        // The lock owner is one only where the flags of the write say so
        let locked = WriteFlags::FUSE_WRITE_LOCKOWNER;
        dispatch(&se, write_in(ino, locked));
        let Stored::Write(.., write_flags, _, owner) = stored() else {
            panic!("not a write");
        };
        assert_eq!((write_flags, owner), (locked, Some(lock_owner)));
        assert_eq!(reply(&mut kernel), (0, written));

        // fuse_flush_in is the handle, a word that is not used, and the lock owner
        let flush_in = [handle, 0, lock_owner.0];
        dispatch(&se, raw_request(fuse_opcode::FUSE_FLUSH, ino.0, &flush_in));
        assert_eq!(stored(), Stored::Flush(ino, FILE_HANDLE, lock_owner));
        assert_eq!(reply(&mut kernel), done);

        // fuse_fsync_in is the handle and flags, the first of which is for the data alone
        let (all, data_only) = ([handle, 0], [handle, pair(1, 0)]);
        dispatch(&se, raw_request(fuse_opcode::FUSE_FSYNC, ino.0, &data_only));
        assert_eq!(stored(), Stored::Fsync(ino, FILE_HANDLE, true));
        assert_eq!(reply(&mut kernel), done);
        dispatch(&se, raw_request(fuse_opcode::FUSE_FSYNC, ino.0, &all));
        assert_eq!(stored(), Stored::Fsync(ino, FILE_HANDLE, false));
        assert_eq!(reply(&mut kernel), done);
        dispatch(
            &se,
            raw_request(fuse_opcode::FUSE_FSYNCDIR, ino.0, &data_only),
        );
        assert_eq!(stored(), Stored::Fsyncdir(ino, FILE_HANDLE, true));
        assert_eq!(reply(&mut kernel), done);
        dispatch(&se, raw_request(fuse_opcode::FUSE_FSYNCDIR, ino.0, &all));
        assert_eq!(stored(), Stored::Fsyncdir(ino, FILE_HANDLE, false));
        assert_eq!(reply(&mut kernel), done);

        // What is not stored is answered with the error
        let requests = [
            write_in(FULL, cached),
            raw_request(fuse_opcode::FUSE_FLUSH, FULL.0, &flush_in),
            raw_request(fuse_opcode::FUSE_FSYNC, FULL.0, &all),
            raw_request(fuse_opcode::FUSE_FSYNCDIR, FULL.0, &all),
        ];
        for request in requests {
            dispatch(&se, request);
            assert_eq!(reply(&mut kernel), (libc::ENOSPC, vec![]));
        }
    }

    /// A filesystem without the methods stores nothing, as a `Filesystem` without them
    /// stores nothing
    #[test]
    fn storing_is_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |opcode, arguments: &[u64]| {
            dispatch(&se, raw_request(opcode, 2, arguments));
            reply(&mut kernel)
        };
        let not_implemented = (libc::ENOSYS, vec![]);

        // A write of no data
        let write = answer(fuse_opcode::FUSE_WRITE, &[0, 0, 0, 0, 0]);
        assert_eq!(write, not_implemented);
        let flush = answer(fuse_opcode::FUSE_FLUSH, &[0, 0, 0]);
        assert_eq!(flush, not_implemented);
        let fsync = answer(fuse_opcode::FUSE_FSYNC, &[0, 0]);
        assert_eq!(fsync, not_implemented);
        let fsyncdir = answer(fuse_opcode::FUSE_FSYNCDIR, &[0, 0]);
        assert_eq!(fsyncdir, not_implemented);
    }

    /// The data of a write is the filesystem's to keep once the write is answered, and a
    /// read can be answered with it
    #[test]
    fn the_data_of_a_write_outlives_the_write() {
        let (se, mut kernel) = event_loop(Keeper(Mutex::new(None)));
        let mut answer = |opcode, arguments: &[u64]| {
            dispatch(&se, raw_request(opcode, 2, arguments));
            reply(&mut kernel)
        };

        let data = b"8 bytes.";
        let size = pair(data.len() as u32, 0);
        let write_in = [0, 0, size, 0, 0, u64::from_ne_bytes(*data)];
        let written = (0, size.to_ne_bytes().to_vec());
        assert_eq!(answer(fuse_opcode::FUSE_WRITE, &write_in), written);
        // The request that the data came in is gone by now
        let read = answer(fuse_opcode::FUSE_READ, &[0, 0, size, 0, 0]);
        assert_eq!(read, (0, data.to_vec()));

        // It can be shared between tasks as well
        fn shared<T: Sync>() {}
        shared::<WriteData>();
    }

    #[test]
    #[should_panic(expected = "passthrough")]
    fn open_response_refuses_passthrough() {
        OpenResponse::new(FileHandle(0), FopenFlags::FOPEN_PASSTHROUGH);
    }

    /// A file is opened or created in passthrough mode by the id of its backing file, which
    /// only the methods that open a file can register
    #[test]
    fn a_file_is_opened_by_its_backing_file() {
        let (sender, refused) = mpsc::channel();
        let (se, mut kernel) = event_loop(Backed(sender));
        let refused = || refused.recv_timeout(Duration::from_secs(10)).unwrap();
        let passthrough = FopenFlags::FOPEN_KEEP_CACHE | FopenFlags::FOPEN_PASSTHROUGH;
        let backed = (FILE_HANDLE, passthrough, BACKING);

        // fuse_open_in is the flags of open(2) and those of the request
        dispatch(&se, raw_request(fuse_opcode::FUSE_OPEN, 6, &[0]));
        assert!(!refused());
        let (error, opened) = reply(&mut kernel);
        assert_eq!((error, open_out(&opened)), (0, backed));

        // A file is made by a name, or without one
        let create_in = [0, 0, u64::from_ne_bytes(*NEW)];
        for made in [fuse_opcode::FUSE_CREATE, fuse_opcode::FUSE_TMPFILE] {
            dispatch(&se, raw_request(made, 1, &create_in));
            assert!(!refused());
            let (error, created) = reply(&mut kernel);
            let answer = (ANSWER.ino, Generation(5), ATTR_TTL, ENTRY_TTL);
            assert_eq!((error, entry(&created)), (0, answer));
            // The open file follows the entry
            let opened = &created[size_of::<fuse_abi::fuse_entry_out>()..];
            assert_eq!(open_out(opened), backed);
        }

        // No other method is given a backing file
        dispatch(&se, getattr_request(INodeNo(6)));
        assert!(refused());
        assert_eq!(reply(&mut kernel).0, 0);
    }

    /// A file that is not opened in passthrough mode has no backing file
    #[test]
    fn an_open_without_passthrough_names_no_backing_file() {
        let (se, mut kernel) = event_loop(Nothing);
        dispatch(&se, raw_request(fuse_opcode::FUSE_OPEN, 6, &[0]));
        let (error, opened) = reply(&mut kernel);
        let not_backed = (FileHandle(0), FopenFlags::empty(), 0);
        assert_eq!((error, open_out(&opened)), (0, not_backed));
    }

    /// What the kernel asks reaches the filesystem, and what that answers reaches the kernel
    #[test]
    fn readlink_statfs_and_access_reach_the_filesystem() {
        let (se, mut kernel) = event_loop(Describer);
        let mut answer = |opcode, ino: INodeNo, words: &[u64]| {
            dispatch(&se, raw_request(opcode, ino.0, words));
            reply(&mut kernel)
        };
        let other = INodeNo(2);

        // A readlink is its header alone, as a statfs is
        let target = answer(fuse_opcode::FUSE_READLINK, LINK, &[]);
        assert_eq!(target, (0, TARGET.as_bytes().to_vec()));
        let no_link = answer(fuse_opcode::FUSE_READLINK, other, &[]);
        assert_eq!(no_link, (libc::EINVAL, vec![]));

        // fuse_access_in is the mask and padding
        let allowed = [pair((libc::R_OK | libc::X_OK) as u32, 0)];
        let refused = [pair(libc::W_OK as u32, 0)];
        assert_eq!(
            answer(fuse_opcode::FUSE_ACCESS, LINK, &allowed),
            (0, vec![])
        );
        let not_to_write = answer(fuse_opcode::FUSE_ACCESS, LINK, &refused);
        assert_eq!(not_to_write, (libc::EACCES, vec![]));
        let not_other = answer(fuse_opcode::FUSE_ACCESS, other, &allowed);
        assert_eq!(not_other, (libc::EACCES, vec![]));

        let no_statistics = answer(fuse_opcode::FUSE_STATFS, other, &[]);
        assert_eq!(no_statistics, (libc::EIO, vec![]));
        dispatch(&se, raw_request(fuse_opcode::FUSE_STATFS, LINK.0, &[]));
        assert_eq!(statfs_out(&mut kernel), ([1, 2, 3, 4, 5], [6, 7, 8]));
    }

    /// A filesystem without `statfs` is an empty one, as one without `Filesystem::statfs` is
    #[test]
    fn statfs_succeeds_by_default() {
        let (se, mut kernel) = event_loop(Nothing);

        dispatch(&se, raw_request(fuse_opcode::FUSE_STATFS, 1, &[]));
        assert_eq!(statfs_out(&mut kernel), ([0; 5], [512, 255, 0]));
    }

    /// What a method runs within `interruptible()` is dropped where it waits when its request
    /// is interrupted, and the method answers `EINTR`
    #[test]
    fn what_is_interruptible_is_dropped_when_its_request_is_interrupted() {
        let (fs, events) = Waiter::new();
        let (se, mut kernel) = event_loop(fs);
        let event = || events.recv_timeout(Duration::from_secs(10)).unwrap();

        let getattr = getattr_request(WAITS);
        let unique = getattr.unique();
        let handled = dispatch_apart(&se, getattr);
        assert_eq!(event(), Event::Started);
        dispatch(&se, interrupt_request(unique));
        assert_eq!(event(), Event::Dropped);
        assert_eq!(reply(&mut kernel), (libc::EINTR, vec![]));
        handled.join().unwrap();
    }

    /// The kernel sends an interrupt as soon as its request was read, so that another event
    /// loop may read it before the request is passed to its method. The session passes it on
    /// once the request is, before or after the method reaches `interruptible()`
    #[test]
    fn an_interrupt_read_before_its_request_reaches_it() {
        let (fs, _events) = Waiter::new();
        let (se, mut kernel) = event_loop(fs);

        let getattr = getattr_request(WAITS);
        dispatch(&se, interrupt_request(getattr.unique()));
        dispatch(&se, getattr);
        assert_eq!(reply(&mut kernel), (libc::EINTR, vec![]));
    }

    /// A method is not dropped when its request is interrupted: it goes on, and answers the
    /// request itself
    #[test]
    fn a_method_is_not_dropped_when_its_request_is_interrupted() {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);
        let event = || events.recv_timeout(Duration::from_secs(10)).unwrap();

        let getattr = getattr_request(ANSWERS);
        let unique = getattr.unique();
        let handled = dispatch_apart(&se, getattr);
        assert_eq!(event(), Event::Started);
        dispatch(&se, interrupt_request(unique));
        assert_unanswered(&mut kernel);
        let_go.notify_one();
        let (error, attr_out) = reply(&mut kernel);
        assert_eq!(error, 0);
        // fuse_attr_out is how long the attributes are valid, then the attributes, inode first
        assert_eq!(attr_out[16..24], ANSWERS.0.to_ne_bytes());
        handled.join().unwrap();
    }

    /// An interrupt that comes before a method runs `interruptible()` is not lost: what the
    /// method then runs within it is not run at all, and the method answers `EINTR`
    #[test]
    fn an_interrupt_that_came_before_ends_what_is_interruptible_at_once() {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);
        let event = || events.recv_timeout(Duration::from_secs(10)).unwrap();

        let getattr = getattr_request(WAITS_AFTER);
        let unique = getattr.unique();
        let handled = dispatch_apart(&se, getattr);
        assert_eq!(event(), Event::Started);
        dispatch(&se, interrupt_request(unique));
        // The method is polled meanwhile, so that the interrupt is one kept for later
        assert_unanswered(&mut kernel);
        let_go.notify_one();
        assert_eq!(reply(&mut kernel), (libc::EINTR, vec![]));
        handled.join().unwrap();
        // What would have waited within `interruptible()` was never started, so never dropped
        assert!(events.try_recv().is_err());
    }

    /// A release of the file `FILE_HANDLE`: fuse_release_in is the handle, the flags of the
    /// open and of the release, and a lock owner
    fn release_request() -> AlignedRequest {
        raw_request(fuse_opcode::FUSE_RELEASE, 5, &[FILE_HANDLE.0, 0, 0])
    }

    /// A flush of the file `FILE_HANDLE`: fuse_flush_in is the handle, padding and a lock
    /// owner
    fn flush_request() -> AlignedRequest {
        raw_request(fuse_opcode::FUSE_FLUSH, 5, &[FILE_HANDLE.0, 0, 0])
    }

    /// Interrupts `request` while its method waits, and returns the reply to it: there is
    /// none until the method was let go, as the method is not dropped
    fn reply_despite_an_interrupt(request: AlignedRequest) -> (i32, Vec<u8>) {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);

        let unique = request.unique();
        let handled = dispatch_apart(&se, request);
        let started = events.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(started, Event::Started);
        dispatch(&se, interrupt_request(unique));
        assert_unanswered(&mut kernel);
        let_go.notify_one();
        let reply = reply(&mut kernel);
        handled.join().unwrap();
        reply
    }

    /// The kernel sends no second release, so that one is not dropped part way
    #[test]
    fn a_release_is_not_interrupted() {
        assert_eq!(reply_despite_an_interrupt(release_request()), (0, vec![]));
    }

    /// Nor a second flush. A process that is killed closes its files as it dies, and the
    /// kernel interrupts each of those flushes
    #[test]
    fn a_flush_is_not_interrupted() {
        assert_eq!(reply_despite_an_interrupt(flush_request()), (0, vec![]));
    }

    /// The kernel interrupts such a flush as soon as it was read, so that another event loop
    /// may read the interrupt before the flush is passed to its method
    #[test]
    fn an_interrupt_read_before_its_flush_does_not_reach_it() {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);

        let flush = flush_request();
        dispatch(&se, interrupt_request(flush.unique()));
        let handled = dispatch_apart(&se, flush);
        let started = events.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(started, Event::Started);
        assert_unanswered(&mut kernel);
        let_go.notify_one();
        assert_eq!(reply(&mut kernel), (0, vec![]));
        handled.join().unwrap();
    }

    /// A request about a POSIX lock reaches its method with the range, the type and the
    /// owner that the kernel sent. A getlk is answered with the lock that stands in the way
    /// or that none does, and a setlk with whether the lock was set
    #[test]
    fn getlk_and_setlk_reach_the_filesystem() {
        let (sender, locked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Locker(sender));
        let locked = || locked.recv_timeout(Duration::from_secs(10)).unwrap();
        let (ino, owner, to_end) = (INodeNo(6), LockOwner(77), i64::MAX as u64);
        let (getlk, setlk) = (LockAsk::Get, LockAsk::Set);

        // A getlk names no process. Where nothing conflicts, the answer is the range that
        // was asked about, with the type that is of no lock
        dispatch(&se, lock_request(getlk, ino, (10, 19), (WRLCK, 0), false));
        let get = Locked::Get(ino, FILE_HANDLE, owner, 10, 19, LockType::Write);
        assert_eq!(locked(), get);
        assert_eq!(lock_out(&mut kernel), (10, 19, UNLCK, 0));
        // Where a lock conflicts, the answer is that lock
        dispatch(
            &se,
            lock_request(getlk, CONTENDED, (0, to_end), (WRLCK, 0), false),
        );
        let get = Locked::Get(CONTENDED, FILE_HANDLE, owner, 0, to_end, LockType::Write);
        assert_eq!(locked(), get);
        assert_eq!(lock_out(&mut kernel), (100, 199, RDLCK, HOLDER));
        // As Linux asks for the locks of the owner itself
        dispatch(&se, lock_request(getlk, ino, (0, 5), (UNLCK, 0), false));
        let get = Locked::Get(ino, FILE_HANDLE, owner, 0, 5, LockType::Unlock);
        assert_eq!(locked(), get);
        assert_eq!(lock_out(&mut kernel), (0, 5, UNLCK, 0));

        // A setlk does not wait for the lock, and a setlkw does
        dispatch(
            &se,
            lock_request(setlk, ino, (0, to_end), (RDLCK, 300), false),
        );
        let set = Locked::Set(
            ino,
            FILE_HANDLE,
            owner,
            0,
            to_end,
            LockType::Read,
            300,
            true,
        );
        assert_eq!(locked(), set);
        assert_eq!(reply(&mut kernel), (0, vec![]));
        let setlkw = LockAsk::SetAndWait;
        dispatch(
            &se,
            lock_request(setlkw, ino, (4096, 8191), (WRLCK, 300), false),
        );
        let set = Locked::Set(
            ino,
            FILE_HANDLE,
            owner,
            4096,
            8191,
            LockType::Write,
            300,
            false,
        );
        assert_eq!(locked(), set);
        assert_eq!(reply(&mut kernel), (0, vec![]));
        // An unlock names no process either
        dispatch(
            &se,
            lock_request(setlk, ino, (0, to_end), (UNLCK, 0), false),
        );
        let set = Locked::Set(
            ino,
            FILE_HANDLE,
            owner,
            0,
            to_end,
            LockType::Unlock,
            0,
            true,
        );
        assert_eq!(locked(), set);
        assert_eq!(reply(&mut kernel), (0, vec![]));

        // What is not locked is answered with the error
        dispatch(
            &se,
            lock_request(setlk, CONTENDED, (150, 150), (WRLCK, 300), false),
        );
        assert_eq!(reply(&mut kernel), (libc::EAGAIN, vec![]));
    }

    /// A BSD lock reaches `flock`, and by default `setlk`, as a lock on every byte of the
    /// file
    #[test]
    fn a_bsd_lock_reaches_flock_or_else_setlk() {
        let (ino, owner, to_end) = (INodeNo(6), LockOwner(77), i64::MAX as u64);
        let (setlk, setlkw) = (LockAsk::Set, LockAsk::SetAndWait);

        let (sender, locked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Flocker(sender));
        let locked = || locked.recv_timeout(Duration::from_secs(10)).unwrap();
        dispatch(
            &se,
            lock_request(setlkw, ino, (0, to_end), (WRLCK, 300), true),
        );
        let flock = Locked::Flock(ino, FILE_HANDLE, owner, LockType::Write, 300, false);
        assert_eq!(locked(), flock);
        assert_eq!(reply(&mut kernel), (0, vec![]));
        dispatch(&se, lock_request(setlk, ino, (0, to_end), (UNLCK, 0), true));
        let flock = Locked::Flock(ino, FILE_HANDLE, owner, LockType::Unlock, 0, true);
        assert_eq!(locked(), flock);
        assert_eq!(reply(&mut kernel), (0, vec![]));
        dispatch(
            &se,
            lock_request(setlk, CONTENDED, (0, to_end), (RDLCK, 300), true),
        );
        assert_eq!(reply(&mut kernel), (libc::EAGAIN, vec![]));

        // The range is not that of the request, which a BSD lock has none of
        let (sender, locked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Locker(sender));
        dispatch(&se, lock_request(setlkw, ino, (7, 8), (RDLCK, 300), true));
        let set = Locked::Set(
            ino,
            FILE_HANDLE,
            owner,
            0,
            to_end,
            LockType::Read,
            300,
            false,
        );
        assert_eq!(locked.recv_timeout(Duration::from_secs(10)).unwrap(), set);
        assert_eq!(reply(&mut kernel), (0, vec![]));
    }

    /// A request for a lock of a type that there is none of is refused, without the
    /// filesystem being asked
    #[test]
    fn a_lock_of_no_type_is_refused() {
        let (sender, locked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Locker(sender));
        let no_type = (7, 300);

        for (ask, flock) in [
            (LockAsk::Get, false),
            (LockAsk::Set, false),
            (LockAsk::SetAndWait, false),
            (LockAsk::Set, true),
        ] {
            dispatch(&se, lock_request(ask, INodeNo(6), (0, 9), no_type, flock));
            assert_eq!(reply(&mut kernel), (libc::EINVAL, vec![]));
        }
        assert!(locked.try_recv().is_err());
    }

    /// A wait for a lock within `interruptible()` is dropped when its request is interrupted,
    /// as the process that waits is signalled
    #[test]
    fn a_wait_for_a_lock_is_interrupted() {
        let (sender, locked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Locker(sender));
        let locked = || locked.recv_timeout(Duration::from_secs(10)).unwrap();

        let setlkw = LockAsk::SetAndWait;
        let wait = lock_request(setlkw, CONTENDED, (0, 9), (WRLCK, 300), false);
        let unique = wait.unique();
        let handled = dispatch_apart(&se, wait);
        let owner = LockOwner(77);
        let set = Locked::Set(
            CONTENDED,
            FILE_HANDLE,
            owner,
            0,
            9,
            LockType::Write,
            300,
            false,
        );
        assert_eq!(locked(), set);
        dispatch(&se, interrupt_request(unique));
        assert_eq!(locked(), Locked::Abandoned);
        assert_eq!(reply(&mut kernel), (libc::EINTR, vec![]));
        handled.join().unwrap();
    }

    /// A filesystem without the methods has no locks, as a `Filesystem` without them has
    /// none
    #[test]
    fn locks_are_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        for (ask, flock) in [
            (LockAsk::Get, false),
            (LockAsk::Set, false),
            (LockAsk::SetAndWait, false),
            (LockAsk::Set, true),
        ] {
            let request = lock_request(ask, INodeNo(6), (0, 9), (RDLCK, 300), flock);
            dispatch(&se, request);
            assert_eq!(reply(&mut kernel), (libc::ENOSYS, vec![]));
        }
    }

    /// An extended attribute is read as it was last set, until it is removed
    #[test]
    fn an_extended_attribute_is_set_read_and_removed() {
        let (se, mut kernel) = event_loop(Attributed::default());
        let mut answer = |request| {
            dispatch(&se, request);
            reply(&mut kernel)
        };
        let (file, other) = (INodeNo(5), INodeNo(6));
        let done = (0, vec![]);
        let lacking = (Errno::NO_XATTR.code(), vec![]);
        let get = |ino, name| getxattr_request(ino, Some(name), 64);

        let set = setxattr_request(file, NAME, b"a value!", CREATE);
        assert_eq!(answer(set), done);
        // The flags reach the filesystem, which refuses by them
        let set_again = setxattr_request(file, NAME, b"another!", CREATE);
        assert_eq!(answer(set_again), (libc::EEXIST, vec![]));
        assert_eq!(answer(get(file, NAME)), (0, b"a value!".to_vec()));
        let replace = setxattr_request(file, NAME, b"another!", XattrFlags::empty());
        assert_eq!(answer(replace), done);
        assert_eq!(answer(get(file, NAME)), (0, b"another!".to_vec()));

        // It is of that file and by that name alone
        assert_eq!(answer(get(other, NAME)), lacking);
        assert_eq!(answer(get(file, OTHER_NAME)), lacking);
        assert_eq!(answer(removexattr_request(other, NAME)), lacking);
        assert_eq!(answer(removexattr_request(file, OTHER_NAME)), lacking);

        assert_eq!(answer(removexattr_request(file, NAME)), done);
        assert_eq!(answer(get(file, NAME)), lacking);
    }

    /// The kernel asks for a value, or for the names of a file's attributes, in a buffer of
    /// some size, and with a size of 0 for how long either is. The filesystem is asked the
    /// same of each, and the request answered by its size
    #[test]
    fn a_value_and_the_names_are_answered_by_the_size_asked_for() {
        let (se, mut kernel) = event_loop(Attributed::default());
        let mut answer = |request| {
            dispatch(&se, request);
            reply(&mut kernel)
        };
        let (file, other) = (INodeNo(5), INodeNo(6));
        // fuse_getxattr_out is the length and padding
        let length = |length: u32| (0, pair(length, 0).to_ne_bytes().to_vec());
        let too_long = (libc::ERANGE, vec![]);
        for name in [NAME, OTHER_NAME] {
            let set = setxattr_request(file, name, b"a value!", XattrFlags::empty());
            assert_eq!(answer(set), (0, vec![]));
        }

        assert_eq!(answer(getxattr_request(file, Some(NAME), 0)), length(8));
        let value = (0, b"a value!".to_vec());
        assert_eq!(answer(getxattr_request(file, Some(NAME), 8)), value);
        assert_eq!(answer(getxattr_request(file, Some(NAME), 7)), too_long);

        // In the order of the filesystem, each name ended by its NUL
        let names = (0, [*OTHER_NAME, *NAME].concat());
        assert_eq!(answer(getxattr_request(file, None, 0)), length(16));
        assert_eq!(answer(getxattr_request(file, None, 16)), names);
        assert_eq!(answer(getxattr_request(file, None, 15)), too_long);

        // A file without attributes has an empty list
        assert_eq!(answer(getxattr_request(other, None, 0)), length(0));
        assert_eq!(answer(getxattr_request(other, None, 16)), (0, vec![]));
    }

    /// A filesystem is given the whole of an attribute, and is not asked to set a part of
    /// one at a position, as macOS can
    #[test]
    fn a_setxattr_at_a_position_is_refused() {
        let adapter = adapter(Attributed::default());
        let header = fuse_abi::fuse_in_header::new_zeroed();
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reply = ReplyEmpty::new(RequestId(0), ReplySender::Capture(sent.clone()));
        let (request, name) = (Request::ref_cast(&header), OsStr::new("user.kv"));

        adapter.setxattr(request, INodeNo(2), name, b"a part", 0, 1, false, reply);

        // What is sent starts with fuse_out_header, which is a length and an error
        let error = i32::from_ne_bytes(sent.lock().unwrap()[4..8].try_into().unwrap());
        assert_eq!(error, -Errno::EINVAL.code());
        assert!(adapter.inner.0.lock().is_empty());
    }

    /// A filesystem without the methods has no extended attributes, as a `Filesystem`
    /// without them has none
    #[test]
    fn extended_attributes_are_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |request| {
            dispatch(&se, request);
            reply(&mut kernel)
        };
        let file = INodeNo(5);
        let not_implemented = (libc::ENOSYS, vec![]);

        let set = setxattr_request(file, NAME, b"a value!", XattrFlags::empty());
        assert_eq!(answer(set), not_implemented);
        let get = getxattr_request(file, Some(NAME), 64);
        assert_eq!(answer(get), not_implemented);
        let list = getxattr_request(file, None, 64);
        assert_eq!(answer(list), not_implemented);
        assert_eq!(answer(removexattr_request(file, NAME)), not_implemented);
    }

    /// fuse_poll_in is the file handle, the handle to notify by, the flags and the events
    fn poll_request(
        ino: INodeNo,
        notify: u64,
        flags: PollFlags,
        events: PollEvents,
    ) -> AlignedRequest {
        let poll_in = [FILE_HANDLE.0, notify, pair(flags.bits(), events.bits())];
        raw_request(fuse_opcode::FUSE_POLL, ino.0, &poll_in)
    }

    /// fuse_ioctl_in is the file handle, the flags, the command, the argument of the caller,
    /// which a filesystem is not given, and how much data goes in and out. `data` follows it
    fn ioctl_request(
        ino: INodeNo,
        flags: IoctlFlags,
        command: u32,
        (data, in_size): (&[u8; 8], u32),
        out_size: u32,
    ) -> AlignedRequest {
        let sizes = pair(in_size, out_size);
        let data = u64::from_ne_bytes(*data);
        let ioctl_in = [FILE_HANDLE.0, pair(flags.bits(), command), 0, sizes, data];
        raw_request(fuse_opcode::FUSE_IOCTL, ino.0, &ioctl_in)
    }

    /// fuse_bmap_in is the block, the size of a block, and padding
    fn bmap_request(ino: INodeNo, block: u64, block_size: u32) -> AlignedRequest {
        raw_request(fuse_opcode::FUSE_BMAP, ino.0, &[block, pair(block_size, 0)])
    }

    /// What the kernel asks reaches the filesystem, and what that answers reaches the kernel
    #[test]
    fn poll_ioctl_and_bmap_reach_the_filesystem() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Device(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        let file = INodeNo(6);

        // Nothing waits for the file, so that there is nothing to notify
        let events = PollEvents::POLLIN | PollEvents::POLLOUT;
        dispatch(&se, poll_request(file, 77, PollFlags::empty(), events));
        assert_eq!(asked(), Asked::Poll(file, FILE_HANDLE, events, None));
        // fuse_poll_out is the events and padding
        let ready = (0, pair(READY.bits(), 0).to_ne_bytes().to_vec());
        assert_eq!(reply(&mut kernel), ready);

        let wait = PollFlags::FUSE_POLL_SCHEDULE_NOTIFY;
        dispatch(&se, poll_request(file, 77, wait, events));
        assert_eq!(asked(), Asked::Poll(file, FILE_HANDLE, events, Some(77)));
        // A notification has its code where a reply has its error, and is of the handle
        let poll_code = fuse_abi::fuse_notify_code::FUSE_POLL as i32;
        let notified = (-poll_code, 77_u64.to_ne_bytes().to_vec());
        assert_eq!(reply(&mut kernel), notified);
        assert_eq!(reply(&mut kernel), ready);

        let flags = IoctlFlags::FUSE_IOCTL_DIR | IoctlFlags::FUSE_IOCTL_32BIT;
        let command = 0xC008_4501;
        // Of the data that follows, only as much as goes in is the caller's
        dispatch(
            &se,
            ioctl_request(file, flags, command, (b"abcdefgh", 5), 16),
        );
        let data = b"abcde".to_vec();
        let ioctl = Asked::Ioctl(file, FILE_HANDLE, flags, command, data, 16);
        assert_eq!(asked(), ioctl);
        let (error, ioctl_out) = reply(&mut kernel);
        assert_eq!(error, 0);
        // fuse_ioctl_out is the result, flags that are none, and two counts that only an
        // unrestricted ioctl uses. The data follows it
        assert_eq!(ioctl_out[..8], pair(5, 0).to_ne_bytes());
        assert_eq!(&ioctl_out[16..], b"edcba");

        dispatch(&se, bmap_request(file, 21, 4096));
        assert_eq!(asked(), Asked::Bmap(file, 4096, 21));
        // fuse_bmap_out is the block
        assert_eq!(reply(&mut kernel), (0, 42_u64.to_ne_bytes().to_vec()));

        // An error of the filesystem is the answer
        dispatch(&se, poll_request(FAULTY, 77, wait, events));
        dispatch(
            &se,
            ioctl_request(FAULTY, flags, command, (b"abcdefgh", 0), 0),
        );
        dispatch(&se, bmap_request(FAULTY, 21, 4096));
        for _ in 0..3 {
            asked();
            assert_eq!(reply(&mut kernel), (libc::EPERM, vec![]));
        }
    }

    /// An ioctl that is not restricted to the data that its command tells of is refused,
    /// without the filesystem being asked
    #[test]
    fn an_unrestricted_ioctl_is_not_passed_on() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Device(sender));
        let flags = IoctlFlags::FUSE_IOCTL_UNRESTRICTED;
        dispatch(
            &se,
            ioctl_request(INodeNo(6), flags, 1, (b"abcdefgh", 8), 0),
        );
        assert_eq!(reply(&mut kernel), (libc::ENOSYS, vec![]));
        assert!(asked.try_recv().is_err());
    }

    #[test]
    fn poll_ioctl_and_bmap_are_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let file = INodeNo(6);
        let wait = PollFlags::FUSE_POLL_SCHEDULE_NOTIFY;
        dispatch(&se, poll_request(file, 77, wait, PollEvents::POLLIN));
        dispatch(
            &se,
            ioctl_request(file, IoctlFlags::empty(), 1, (b"abcdefgh", 8), 8),
        );
        dispatch(&se, bmap_request(file, 21, 4096));
        for _ in 0..3 {
            assert_eq!(reply(&mut kernel), (libc::ENOSYS, vec![]));
        }
    }

    /// The name of a volume reaches the filesystem, whose answer reaches the kernel
    #[cfg(target_os = "macos")]
    #[test]
    fn setvolname_reaches_the_filesystem() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Device(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        // The request is the name, with the NUL that ends it
        let named = |name: &[u8; 8]| {
            let name = [u64::from_ne_bytes(*name)];
            raw_request(fuse_opcode::FUSE_SETVOLNAME, 1, &name)
        };

        dispatch(&se, named(NEW));
        assert_eq!(asked(), Asked::SetVolName("new.txt".into()));
        assert_eq!(reply(&mut kernel), (0, vec![]));

        dispatch(&se, named(b"faulty\0\0"));
        assert_eq!(asked(), Asked::SetVolName("faulty".into()));
        assert_eq!(reply(&mut kernel), (libc::EPERM, vec![]));

        let (se, mut kernel) = event_loop(Nothing);
        dispatch(&se, named(NEW));
        assert_eq!(reply(&mut kernel), (libc::ENOSYS, vec![]));
    }

    /// The names that a [`Listing`] lists, in their order. The inode of each is its place in
    /// the list plus 10
    const LISTED: [&str; 4] = [".", "..", "file", "a-longer-name"];

    /// What a [`Listing`] was asked for, and the names that fit in its reply
    type Listed = (INodeNo, FileHandle, u64, Vec<&'static str>);

    /// A directory of [`LISTED`], with the attributes of each
    struct Listing(mpsc::Sender<Listed>);

    impl Listing {
        /// What a lookup of the name at `index` would be answered with
        fn entry(index: usize) -> EntryResponse {
            let attr = FileAttr {
                ino: INodeNo(10 + index as u64),
                size: 100 + index as u64,
                kind: if index < 2 {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                ..ANSWER
            };
            let attr_ttl = Duration::from_secs(1 + index as u64);
            EntryResponse::new(attr_ttl, Duration::from_millis(500), attr, Generation(7))
        }
    }

    impl AsyncFilesystem for Listing {
        async fn readdir(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            mut builder: DirEntListBuilder,
        ) -> Result<DirEntList> {
            let mut fitted = Vec::new();
            for (index, name) in LISTED.iter().enumerate().skip(offset as usize) {
                let attr = Self::entry(index).attr;
                if builder
                    .add(index as u64 + 1, name, attr.ino, attr.kind)
                    .is_err()
                {
                    break;
                }
                fitted.push(*name);
            }
            self.0.send((ino, file_handle, offset, fitted)).unwrap();
            if ino == FAULTY {
                return Err(Errno::EPERM);
            }
            Ok(builder.build())
        }

        async fn readdirplus(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            mut builder: DirEntPlusListBuilder,
        ) -> Result<DirEntPlusList> {
            let mut fitted = Vec::new();
            for (index, name) in LISTED.iter().enumerate().skip(offset as usize) {
                if builder
                    .add(index as u64 + 1, name, &Self::entry(index))
                    .is_err()
                {
                    break;
                }
                fitted.push(*name);
            }
            self.0.send((ino, file_handle, offset, fitted)).unwrap();
            if ino == FAULTY {
                return Err(Errno::EPERM);
            }
            Ok(builder.build())
        }
    }

    /// One entry of a reply to a readdirplus
    #[derive(Debug, PartialEq)]
    struct PlusEntry {
        name: String,
        offset: u64,
        /// The inode and the type of the file, as the entry of the directory has them
        listed_as: (INodeNo, u32),
        /// The inode, its generation, and how long the attributes and the entry may be
        /// cached, as a lookup is answered
        entry: (INodeNo, Generation, Duration, Duration),
        size: u64,
    }

    /// The entry that a [`Listing`] answers with for the name at `index`
    fn listed(index: usize) -> PlusEntry {
        let ino = INodeNo(10 + index as u64);
        let file_type = if index < 2 {
            libc::DT_DIR
        } else {
            libc::DT_REG
        };
        let attr_ttl = Duration::from_secs(1 + index as u64);
        PlusEntry {
            name: LISTED[index].to_string(),
            offset: index as u64 + 1,
            listed_as: (ino, file_type.into()),
            entry: (ino, Generation(7), attr_ttl, Duration::from_millis(500)),
            size: 100 + index as u64,
        }
    }

    /// The bytes of a fuse_entry_out, which starts each entry of a reply to a readdirplus.
    /// It is longer on macOS, whose attributes have more fields
    const ENTRY_OUT: usize = size_of::<fuse_abi::fuse_entry_out>();

    /// The bytes that an entry by the name `name` takes in a reply to a readdirplus: a
    /// fuse_entry_out, a fuse_dirent of 24 bytes and the name, rounded up to 8 bytes
    fn plus_entry_size(name: &str) -> usize {
        (ENTRY_OUT + 24 + name.len()).next_multiple_of(8)
    }

    /// The entries of a reply to a readdirplus
    fn plus_entries(mut reply: &[u8]) -> Vec<PlusEntry> {
        let mut entries = Vec::new();
        while !reply.is_empty() {
            let word = |at: usize| u64::from_ne_bytes(reply[at..at + 8].try_into().unwrap());
            let half = |at: usize| u32::from_ne_bytes(reply[at..at + 4].try_into().unwrap());
            // The attributes of a fuse_entry_out come after 40 bytes, and start with the
            // inode and the size. After the fuse_entry_out comes a fuse_dirent: the inode,
            // the offset, the length of the name and the type. Then comes the name
            let name_len = half(ENTRY_OUT + 16) as usize;
            let name = &reply[ENTRY_OUT + 24..ENTRY_OUT + 24 + name_len];
            let name = String::from_utf8(name.to_vec()).unwrap();
            entries.push(PlusEntry {
                offset: word(ENTRY_OUT + 8),
                listed_as: (INodeNo(word(ENTRY_OUT)), half(ENTRY_OUT + 20)),
                entry: entry(&reply[..ENTRY_OUT]),
                size: word(48),
                name: name.clone(),
            });
            reply = &reply[plus_entry_size(&name)..];
        }
        entries
    }

    /// A readdirplus of `ino` from `offset`, with room for `size` bytes of entries.
    /// fuse_read_in is the handle, the offset, the size and flags, then a lock owner and
    /// more flags
    fn readdirplus_request(ino: INodeNo, offset: u64, size: u32) -> AlignedRequest {
        let read_in = [FILE_HANDLE.0, offset, pair(size, 0), 0, 0];
        raw_request(fuse_opcode::FUSE_READDIRPLUS, ino.0, &read_in)
    }

    /// What the kernel asks for reaches the filesystem, and each entry reaches the kernel
    /// with all that a lookup of it would be answered with
    #[test]
    fn readdirplus_reaches_the_filesystem() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Listing(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        let mut answer = |request| {
            dispatch(&se, request);
            let (error, entries) = reply(&mut kernel);
            (error, plus_entries(&entries))
        };
        let directory = INodeNo(5);

        let all = answer(readdirplus_request(directory, 0, 4096));
        assert_eq!(asked(), (directory, FILE_HANDLE, 0, LISTED.to_vec()));
        assert_eq!(all, (0, (0..4).map(listed).collect()));

        // Past the last entry there is nothing to add, and the empty reply ends the listing
        let end = answer(readdirplus_request(directory, 4, 4096));
        assert_eq!(asked(), (directory, FILE_HANDLE, 4, vec![]));
        assert_eq!(end, (0, vec![]));
    }

    /// Lists one regular file, inode 42, without its attributes
    struct Unattributed;

    impl AsyncFilesystem for Unattributed {
        async fn readdirplus(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            offset: u64,
            mut builder: DirEntPlusListBuilder,
        ) -> Result<DirEntPlusList> {
            if offset == 0 {
                let file = FileType::RegularFile;
                builder
                    .add_without_attr(1, "file", INodeNo(42), file)
                    .unwrap();
            }
            Ok(builder.build())
        }
    }

    /// An entry without attributes reaches the kernel with a node id of 0, so that it is
    /// listed and not looked up, and with its inode number where the listing shows it
    #[test]
    fn a_readdirplus_entry_can_go_without_attributes() {
        let (se, mut kernel) = event_loop(Unattributed);
        dispatch(&se, readdirplus_request(INodeNo(5), 0, 4096));
        let (error, entries) = reply(&mut kernel);
        let unlooked = PlusEntry {
            name: "file".to_string(),
            offset: 1,
            listed_as: (INodeNo(42), libc::DT_REG.into()),
            entry: (INodeNo(0), Generation(0), Duration::ZERO, Duration::ZERO),
            size: 0,
        };
        assert_eq!((error, plus_entries(&entries)), (0, vec![unlooked]));
    }

    /// An entry that does not fit is refused by the builder, and is not sent
    #[test]
    fn a_readdirplus_reply_holds_what_fits() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Listing(sender));
        let fitted = || asked.recv_timeout(Duration::from_secs(10)).unwrap().3;
        let mut answer = |offset, size: usize| {
            dispatch(&se, readdirplus_request(INodeNo(5), offset, size as u32));
            let (error, entries) = reply(&mut kernel);
            assert_eq!(error, 0);
            plus_entries(&entries)
        };
        let sizes = LISTED.map(plus_entry_size);
        // The three short names take as much as each other, and the long one takes more
        assert_eq!(sizes[0], sizes[1]);
        assert_eq!(sizes[1], sizes[2]);
        assert!(sizes[3] > sizes[2]);

        // Room for the first two
        let two = sizes[0] + sizes[1];
        assert_eq!(answer(0, two), [listed(0), listed(1)]);
        assert_eq!(fitted(), [".", ".."]);
        // The kernel goes on from the offset of the last entry it was given. The third
        // entry fits, and the longer one that follows it no longer does
        assert_eq!(answer(2, two), [listed(2)]);
        assert_eq!(fitted(), ["file"]);
        assert_eq!(answer(3, two), [listed(3)]);
        assert_eq!(fitted(), ["a-longer-name"]);

        // With room for exactly all four they are all sent, and a byte less leaves the
        // last one out
        let all: usize = sizes.iter().sum();
        assert_eq!(answer(0, all).len(), 4);
        assert_eq!(fitted(), LISTED);
        assert_eq!(answer(0, all - 1).len(), 3);
        assert_eq!(fitted(), LISTED[..3]);
    }

    /// When the filesystem fails, the kernel is sent its error and none of the entries, not
    /// even those that the builder accepted
    #[test]
    fn a_readdirplus_that_fails_sends_no_entries() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Listing(sender));

        dispatch(&se, readdirplus_request(FAULTY, 0, 4096));

        let asked = asked.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(asked, (FAULTY, FILE_HANDLE, 0, LISTED.to_vec()));
        assert_eq!(reply(&mut kernel), (libc::EPERM, vec![]));
    }

    /// The inode, the offset, the type and the name of each entry of a reply to a readdir.
    /// An entry is a fuse_dirent of 24 bytes and then the name, rounded up to 8 bytes
    fn dir_entries(mut reply: &[u8]) -> Vec<(INodeNo, u64, u32, String)> {
        let mut entries = Vec::new();
        while !reply.is_empty() {
            let word = |at: usize| u64::from_ne_bytes(reply[at..at + 8].try_into().unwrap());
            let half = |at: usize| u32::from_ne_bytes(reply[at..at + 4].try_into().unwrap());
            let name_len = half(16) as usize;
            let name = String::from_utf8(reply[24..24 + name_len].to_vec()).unwrap();
            entries.push((INodeNo(word(0)), word(8), half(20), name));
            reply = &reply[(24 + name_len).next_multiple_of(8)..];
        }
        entries
    }

    /// A readdir of `ino` from `offset`, with room for `size` bytes of entries
    fn readdir_request(ino: INodeNo, offset: u64, size: u32) -> AlignedRequest {
        let read_in = [FILE_HANDLE.0, offset, pair(size, 0), 0, 0];
        raw_request(fuse_opcode::FUSE_READDIR, ino.0, &read_in)
    }

    /// The kernel is sent the list that readdir() returns, which holds the entries that
    /// fitted. When readdir() fails it returns no list, and the kernel is sent no entries
    #[test]
    fn readdir_answers_with_the_list_that_it_returns() {
        let (sender, asked) = mpsc::channel();
        let (se, mut kernel) = event_loop(Listing(sender));
        let asked = || asked.recv_timeout(Duration::from_secs(10)).unwrap();
        let mut answer = |request| {
            dispatch(&se, request);
            let (error, entries) = reply(&mut kernel);
            (error, dir_entries(&entries))
        };
        let directory = INodeNo(5);
        let expected = |index: usize| {
            let entry = listed(index);
            (
                entry.listed_as.0,
                entry.offset,
                entry.listed_as.1,
                entry.name,
            )
        };

        let all = answer(readdir_request(directory, 0, 4096));
        assert_eq!(asked(), (directory, FILE_HANDLE, 0, LISTED.to_vec()));
        assert_eq!(all, (0, (0..4).map(expected).collect()));

        // The first three entries take 32 bytes each, so there is room for two of them
        let two = answer(readdir_request(directory, 0, 64));
        assert_eq!(asked(), (directory, FILE_HANDLE, 0, vec![".", ".."]));
        assert_eq!(two, (0, vec![expected(0), expected(1)]));

        // Past the last entry there is nothing to add, and the empty list ends the listing
        let end = answer(readdir_request(directory, 4, 4096));
        assert_eq!(asked(), (directory, FILE_HANDLE, 4, vec![]));
        assert_eq!(end, (0, vec![]));

        // The entries that were added before the failure are not sent
        let failed = answer(readdir_request(FAULTY, 0, 4096));
        assert_eq!(asked(), (FAULTY, FILE_HANDLE, 0, LISTED.to_vec()));
        assert_eq!(failed, (libc::EPERM, vec![]));
    }

    /// fuse_fallocate_in is the handle, the offset, the length and the mode
    fn fallocate_request(ino: INodeNo, offset: u64, length: u64, mode: u32) -> AlignedRequest {
        let fallocate_in = [FILE_HANDLE.0, offset, length, pair(mode, 0)];
        raw_request(fuse_opcode::FUSE_FALLOCATE, ino.0, &fallocate_in)
    }

    /// fuse_lseek_in is the handle, the offset and the whence
    fn lseek_request(ino: INodeNo, offset: i64, whence: i32) -> AlignedRequest {
        let lseek_in = [FILE_HANDLE.0, offset as u64, pair(whence as u32, 0)];
        raw_request(fuse_opcode::FUSE_LSEEK, ino.0, &lseek_in)
    }

    /// fuse_copy_file_range_in is the handle and the offset to copy from, the inode, the
    /// handle and the offset to copy to, the length and the flags. What it copies to is
    /// inode 8, by `DIR_HANDLE` at 8192
    fn copy_request(ino: INodeNo, offset: u64, len: u64, flags: u64) -> AlignedRequest {
        let copy_in = [FILE_HANDLE.0, offset, 8, DIR_HANDLE.0, 8192, len, flags];
        raw_request(fuse_opcode::FUSE_COPY_FILE_RANGE, ino.0, &copy_in)
    }

    /// The same copy as `copy_request()`, as `FUSE_COPY_FILE_RANGE_64` asks for it
    fn copy_request_64(ino: INodeNo, offset: u64, len: u64) -> AlignedRequest {
        let copy_in = [FILE_HANDLE.0, offset, 8, DIR_HANDLE.0, 8192, len, 0];
        raw_request(fuse_opcode::FUSE_COPY_FILE_RANGE_64, ino.0, &copy_in)
    }

    /// An fallocate, an lseek of each kind and a copy reach their methods with what the
    /// kernel sent, and the kernel is answered with what was found or copied, or why not
    #[test]
    fn fallocate_lseek_and_copy_file_range_reach_the_filesystem() {
        let (sender, ranged) = mpsc::channel();
        let (se, mut kernel) = event_loop(Ranger(sender));
        let ranged = || ranged.recv_timeout(Duration::from_secs(10)).unwrap();
        let ino = INodeNo(6);

        // FALLOC_FL_KEEP_SIZE and FALLOC_FL_PUNCH_HOLE
        dispatch(&se, fallocate_request(ino, 4096, 1024, 3));
        let mode = FallocateFlags::from_bits_retain(3);
        let fallocate = Ranged::Fallocate(ino, FILE_HANDLE, 4096, 1024, mode);
        assert_eq!(ranged(), fallocate);
        assert_eq!(reply(&mut kernel), (0, vec![]));

        // fuse_lseek_out is the offset that was found
        for (raw, whence) in [
            (libc::SEEK_DATA, Whence::Data),
            (libc::SEEK_HOLE, Whence::Hole),
        ] {
            dispatch(&se, lseek_request(ino, 2048, raw));
            assert_eq!(ranged(), Ranged::Lseek(ino, FILE_HANDLE, 2048, whence));
            assert_eq!(reply(&mut kernel), (0, 4096_u64.to_ne_bytes().to_vec()));
        }

        // fuse_write_out is how much was copied
        dispatch(&se, copy_request(ino, 512, 100, 0));
        let from = (ino, FILE_HANDLE, 512);
        let to = (INodeNo(8), DIR_HANDLE, 8192);
        let copy = Ranged::Copy(from, to, 100, CopyFileRangeFlags::empty());
        assert_eq!(ranged(), copy);
        let copied = pair(100, 0).to_ne_bytes().to_vec();
        assert_eq!(reply(&mut kernel), (0, copied));

        // What is not done is answered with the error
        let requests = [
            fallocate_request(FIXED, 0, 1, 0),
            lseek_request(FIXED, 0, libc::SEEK_DATA),
            copy_request(FIXED, 0, 1, 0),
        ];
        for request in requests {
            dispatch(&se, request);
            ranged();
            assert_eq!(reply(&mut kernel), (libc::EPERM, vec![]));
        }
    }

    /// An lseek of another kind, or from before the start of the file, is answered without
    /// the filesystem being asked
    #[test]
    fn an_lseek_that_has_no_answer_is_not_passed_on() {
        let (sender, ranged) = mpsc::channel();
        let (se, mut kernel) = event_loop(Ranger(sender));
        let ino = INodeNo(6);

        dispatch(&se, lseek_request(ino, 0, libc::SEEK_END));
        assert_eq!(reply(&mut kernel), (libc::EINVAL, vec![]));
        dispatch(&se, lseek_request(ino, -1, libc::SEEK_HOLE));
        assert_eq!(reply(&mut kernel), (libc::ENXIO, vec![]));
        // The next thing that the filesystem is asked is this
        dispatch(&se, lseek_request(ino, 1, libc::SEEK_HOLE));
        let asked = ranged.recv_timeout(Duration::from_secs(10));
        assert_eq!(asked, Ok(Ranged::Lseek(ino, FILE_HANDLE, 1, Whence::Hole)));
        assert_eq!(reply(&mut kernel), (0, 2_u64.to_ne_bytes().to_vec()));
    }

    /// An offset that is too large for the kernel is an error. A copy is not asked for
    /// beyond what the reply can report, so that no more is copied than the kernel is told
    #[test]
    fn what_a_reply_has_no_room_for_is_not_sent() {
        let (sender, ranged) = mpsc::channel();
        let (se, mut kernel) = event_loop(Ranger(sender));
        let ino = INodeNo(6);
        let mut copied = |offset: u64, len: u64| {
            dispatch(&se, copy_request(ino, offset, len, 0));
            let asked = match ranged.recv_timeout(Duration::from_secs(10)).unwrap() {
                Ranged::Copy(_, _, len, _) => len,
                other => panic!("not a copy: {other:?}"),
            };
            let (error, written) = reply(&mut kernel);
            let written = u32::from_ne_bytes(written[0..4].try_into().unwrap());
            (asked, error, written)
        };
        // The most that a reply can hold, in whole pages
        let most = u32::MAX - (page_size::get() as u32 - 1);
        assert_eq!(most as usize % page_size::get(), 0);

        // As a kernel that does not cut the length itself may ask
        assert_eq!(copied(0, 1 << 33), (u64::from(most), 0, most));
        assert_eq!(copied(0, u64::from(u32::MAX)), (u64::from(most), 0, most));
        // What fits is asked for as it is
        assert_eq!(copied(0, u64::from(most)), (u64::from(most), 0, most));
        assert_eq!(copied(0, 4096), (4096, 0, 4096));
        // A count of more than was asked for does not wrap around
        assert_eq!(copied(MISCOUNTED, 4096), (4096, 0, u32::MAX));

        dispatch(&se, lseek_request(ino, i64::MAX, libc::SEEK_DATA));
        assert_eq!(reply(&mut kernel), (libc::EOVERFLOW, vec![]));
    }

    /// `FUSE_COPY_FILE_RANGE_64` is answered with a count in 64 bits, as
    /// `fuse_copy_file_range_out`, so a copy of 4 GiB or more is asked for as it is
    #[test]
    fn a_64_bit_copy_is_not_cut_down() {
        let (sender, ranged) = mpsc::channel();
        let (se, mut kernel) = event_loop(Ranger(sender));
        let ino = INodeNo(6);
        let mut copied = |offset: u64, len: u64| {
            dispatch(&se, copy_request_64(ino, offset, len));
            let asked = match ranged.recv_timeout(Duration::from_secs(10)).unwrap() {
                Ranged::Copy(_, _, len, _) => len,
                other => panic!("not a copy: {other:?}"),
            };
            let (error, copied) = reply(&mut kernel);
            (asked, error, u64::from_ne_bytes(copied.try_into().unwrap()))
        };
        assert_eq!(copied(0, 1 << 33), (1 << 33, 0, 1 << 33));
        assert_eq!(copied(0, 4096), (4096, 0, 4096));
        // The kernel answers a count of more than it asked for with `EIO`
        assert_eq!(copied(MISCOUNTED, 4096), (4096, 0, (1 << 32) + 1));

        dispatch(&se, copy_request_64(FIXED, 0, 1));
        ranged.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(reply(&mut kernel), (libc::EPERM, vec![]));
    }

    /// A filesystem without the methods does nothing to a range, as a `Filesystem` without
    /// them does nothing
    #[test]
    fn changing_a_range_is_not_implemented_by_default() {
        let (se, mut kernel) = event_loop(Nothing);
        let mut answer = |request| {
            dispatch(&se, request);
            reply(&mut kernel)
        };
        let ino = INodeNo(6);
        let not_implemented = (libc::ENOSYS, vec![]);

        assert_eq!(answer(fallocate_request(ino, 0, 1, 0)), not_implemented);
        let lseek = lseek_request(ino, 0, libc::SEEK_DATA);
        assert_eq!(answer(lseek), not_implemented);
        assert_eq!(answer(copy_request(ino, 0, 1, 0)), not_implemented);
    }

    /// `init` is given what the kernel offers, and what it asks for is what the kernel is
    /// answered. What it keeps is there for the methods that follow
    #[test]
    fn init_negotiates_the_connection() {
        let (fs, destroyed) = LockAsker::new(false);
        let (session, mut kernel) = handshake(fs);
        let session = session.unwrap();
        // Not asked for by default
        assert!(negotiated(&mut kernel).contains(InitFlags::FUSE_POSIX_LOCKS));
        drop(session);
        let offered = destroyed.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(offered, Some(OFFERED));
    }

    /// The error of an `init` that fails is the one that whoever mounts the filesystem gets
    #[test]
    fn an_error_of_init_fails_the_mount() {
        let (fs, _destroyed) = LockAsker::new(true);
        let (session, mut kernel) = handshake(fs);
        let error = session.err().expect("init failed");
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert_eq!(reply(&mut kernel), (libc::EACCES, vec![]));
    }

    /// A session may be created, may end and may be dropped on a thread that is running async
    /// code of its own, where tokio lets no thread wait for a future, nor for a runtime that
    /// is dropped
    #[cfg(feature = "tokio")]
    #[test]
    fn a_session_is_created_and_dropped_in_async_code() {
        let (fs, destroyed) = LockAsker::new(false);
        let outer = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (session, mut kernel) = outer.block_on(async { handshake(fs) });
        let session = session.unwrap();
        assert!(negotiated(&mut kernel).contains(InitFlags::FUSE_POSIX_LOCKS));
        outer.block_on(async {
            session.filesystem.destroy();
            drop(session);
        });
        let offered = destroyed.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(offered, Some(OFFERED));
    }

    /// The name of the threads of the runtime that a test gives to an adapter
    #[cfg(feature = "tokio")]
    const GIVEN: &str = "given-runtime";

    /// A runtime to give to an adapter, whose threads are named `GIVEN`
    #[cfg(feature = "tokio")]
    fn given_runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name(GIVEN)
            .build()
            .unwrap()
    }

    /// Its `init`, its `getattr` and its `destroy` each spawn a task, and send the name of
    /// the thread that ran it: a thread of the runtime that the method is in
    #[cfg(feature = "tokio")]
    struct Spawner(mpsc::Sender<String>);

    #[cfg(feature = "tokio")]
    impl Spawner {
        fn new() -> (Self, mpsc::Receiver<String>) {
            let (threads, received) = mpsc::channel();
            (Self(threads), received)
        }

        /// Sends nothing once the runtime was shut down, which runs no task
        async fn spawn(&self) {
            let named = tokio::spawn(async { thread::current().name().map(str::to_string) });
            if let Ok(name) = named.await {
                self.0.send(name.unwrap()).unwrap();
            }
        }
    }

    #[cfg(feature = "tokio")]
    impl AsyncFilesystem for Spawner {
        async fn init(&self, _: &mut KernelConfig) -> io::Result<()> {
            self.spawn().await;
            Ok(())
        }

        async fn destroy(&self) {
            self.spawn().await;
        }

        async fn getattr(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            self.spawn().await;
            Err(Errno::ENOENT)
        }
    }

    /// The methods of a filesystem run in the runtime that its adapter is given, which the
    /// adapter leaves running when it is dropped
    #[cfg(feature = "tokio")]
    #[test]
    fn a_filesystem_runs_on_the_runtime_that_its_adapter_is_given() {
        let given = given_runtime();
        let (fs, threads) = Spawner::new();
        let thread = || threads.recv_timeout(Duration::from_secs(10));

        let adapter = AsyncAdapter::with_runtime(fs, given.handle().clone());
        let (session, mut kernel) = handshake_with(adapter);
        let session = session.unwrap();
        negotiated(&mut kernel);
        assert_eq!(thread().as_deref(), Ok(GIVEN));
        session.filesystem.destroy();
        assert_eq!(thread().as_deref(), Ok(GIVEN));
        drop(session);

        let (fs, threads) = Spawner::new();
        let adapter = AsyncAdapter::with_runtime(fs, given.handle().clone());
        let (se, mut kernel) = event_loop_with(adapter);
        dispatch(&se, getattr_request(INodeNo::ROOT));
        assert_eq!(reply(&mut kernel), (libc::ENOENT, vec![]));
        assert_eq!(
            threads.recv_timeout(Duration::from_secs(10)).as_deref(),
            Ok(GIVEN)
        );
        drop(se);

        let still_runs = given.block_on(async { tokio::spawn(async { GIVEN }).await });
        assert_eq!(still_runs.unwrap(), GIVEN);
    }

    /// An adapter created by `with_own_runtime()` runs its filesystem on a runtime of its own
    #[cfg(feature = "tokio")]
    #[test]
    fn a_filesystem_runs_on_the_runtime_that_its_adapter_starts() {
        let given = given_runtime();
        let (fs, threads) = Spawner::new();
        // Even where a runtime is at hand
        let _in_given = given.enter();
        let (se, mut kernel) = event_loop_with(AsyncAdapter::with_own_runtime(fs));
        dispatch(&se, getattr_request(INodeNo::ROOT));
        assert_eq!(reply(&mut kernel), (libc::ENOENT, vec![]));
        let thread = threads.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_ne!(thread, GIVEN);
    }

    /// A request that arrives once the runtime of its adapter was shut down is answered with
    /// an error, as nothing runs its method
    #[cfg(feature = "tokio")]
    #[test]
    fn a_request_is_failed_once_the_runtime_was_shut_down() {
        let given = given_runtime();
        let (fs, threads) = Spawner::new();
        let adapter = AsyncAdapter::with_runtime(fs, given.handle().clone());
        let (se, mut kernel) = event_loop_with(adapter);
        drop(given);
        dispatch(&se, getattr_request(INodeNo::ROOT));
        assert_eq!(reply(&mut kernel), (libc::EIO, vec![]));
        assert!(threads.try_recv().is_err());
    }

    /// Sends on the thread that runs each of its `init`, its `getattr` and its `destroy`
    struct ThreadTeller(mpsc::Sender<thread::ThreadId>);

    impl ThreadTeller {
        fn tell(&self) {
            self.0.send(thread::current().id()).unwrap();
        }
    }

    impl AsyncFilesystem for ThreadTeller {
        async fn init(&self, _: &mut KernelConfig) -> io::Result<()> {
            self.tell();
            Ok(())
        }

        async fn destroy(&self) {
            self.tell();
        }

        async fn getattr(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            self.tell();
            Err(Errno::ENOENT)
        }
    }

    /// On the session threads, a method runs on the thread that asks for it, and has returned
    /// by the time that thread goes on: the one that creates the session for `init`, the one
    /// that passes a request on for its method, and the one that ends the session for
    /// `destroy`. So it does where fuser has the `tokio` feature too
    #[test]
    fn on_the_session_threads_a_method_runs_on_the_thread_that_asks_for_it() {
        let this_thread = Ok(thread::current().id());

        let (sender, threads) = mpsc::channel();
        let adapter = AsyncAdapter::on_session_threads(ThreadTeller(sender));
        let (session, mut kernel) = handshake_with(adapter);
        let session = session.unwrap();
        assert_eq!(threads.try_recv(), this_thread);
        negotiated(&mut kernel);
        session.filesystem.destroy();
        assert_eq!(threads.try_recv(), this_thread);
        drop(session);

        let (sender, threads) = mpsc::channel();
        let adapter = AsyncAdapter::on_session_threads(ThreadTeller(sender));
        let (se, mut kernel) = event_loop_with(adapter);
        dispatch(&se, getattr_request(INodeNo::ROOT));
        assert_eq!(threads.try_recv(), this_thread);
        assert_eq!(reply(&mut kernel), (libc::ENOENT, vec![]));
    }

    /// Holds a runtime of its own, which it drops in its `destroy`
    #[cfg(feature = "tokio")]
    struct RuntimeOwner(Mutex<Option<Runtime>>);

    #[cfg(feature = "tokio")]
    impl AsyncFilesystem for RuntimeOwner {
        async fn destroy(&self) {
            drop(self.0.lock().take());
        }
    }

    /// On the session threads no runtime runs a method, even where fuser has the `tokio`
    /// feature. So a filesystem may drop a runtime of its own in `destroy`, which tokio
    /// refuses with a panic in async code that a runtime runs
    #[cfg(feature = "tokio")]
    #[test]
    fn on_the_session_threads_a_filesystem_may_drop_its_own_runtime() {
        let fs = RuntimeOwner(Mutex::new(Some(Runtime::new().unwrap())));
        let (session, mut kernel) = handshake_with(AsyncAdapter::on_session_threads(fs));
        let session = session.unwrap();
        negotiated(&mut kernel);
        session.filesystem.destroy();
        let adapter = session.filesystem.fs.as_ref().unwrap();
        assert!(adapter.inner.0.lock().is_none());
    }

    /// Runs `future` as a method is run on the session threads, on a thread of its own, and
    /// returns its output, or `None` if it has not completed after a while
    fn run_apart<O: Send + 'static>(future: impl Future<Output = O> + Send + 'static) -> Option<O> {
        let (sender, output) = mpsc::channel();
        thread::spawn(move || sender.send(session_thread::run(future)));
        output.recv_timeout(Duration::from_secs(10)).ok()
    }

    /// The thread that runs a future polls it again once it was woken: by the future itself,
    /// which is woken before it has returned, and by another thread, while this one sleeps
    #[test]
    fn a_future_that_was_woken_is_polled_again() {
        let mut polls = 0;
        let woke_itself = poll_fn(move |cx| {
            polls += 1;
            if polls == 3 {
                return Poll::Ready(polls);
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        assert_eq!(run_apart(woke_itself), Some(3));

        let notify = Arc::new(Notify::new());
        let (waiting, waits) = mpsc::channel();
        let waited = {
            let notify = notify.clone();
            async move {
                let notified = notify.notified();
                waiting.send(()).unwrap();
                notified.await;
            }
        };
        let waker = thread::spawn(move || {
            waits.recv_timeout(Duration::from_secs(10)).unwrap();
            // Long enough for the other thread to sleep
            thread::sleep(Duration::from_millis(50));
            notify.notify_waiters();
        });
        assert_eq!(run_apart(waited), Some(()));
        waker.join().unwrap();
    }

    /// A blocking call in a future may sleep and be woken by the same means as the thread
    /// that runs the future. A wake of the future is not lost to it
    #[test]
    fn a_wake_is_not_lost_to_code_that_parks_the_thread() {
        let mut woken = false;
        let parks = poll_fn(move |cx| {
            if woken {
                return Poll::Ready(());
            }
            woken = true;
            cx.waker().wake_by_ref();
            // Returns at once, as the thread was unparked, which no later park can tell
            thread::park();
            Poll::Pending
        });
        assert_eq!(run_apart(parks), Some(()));
    }

    /// The thread that runs a future polls it once for each time that it was woken, and
    /// sleeps otherwise: it does not take a wake that it has polled the future for as another
    #[test]
    fn a_future_that_was_not_woken_again_is_not_polled_again() {
        let polls = Arc::new(AtomicUsize::new(0));
        let (wakers, kept) = mpsc::channel();
        let waits = {
            let polls = polls.clone();
            poll_fn(move |cx| match polls.fetch_add(1, Ordering::SeqCst) {
                // Woken before it has returned, so that it is polled again
                0 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                // Not woken until the test does
                1 => {
                    wakers.send(cx.waker().clone()).unwrap();
                    Poll::Pending
                }
                _ => Poll::Ready(()),
            })
        };
        let waker = {
            let polls = polls.clone();
            thread::spawn(move || {
                let waker = kept.recv_timeout(Duration::from_secs(10)).unwrap();
                // Long enough for the other thread to poll again, should it not sleep
                thread::sleep(Duration::from_millis(50));
                let polled = polls.load(Ordering::SeqCst);
                waker.wake();
                polled
            })
        };
        assert_eq!(run_apart(waits), Some(()));
        assert_eq!(waker.join().unwrap(), 2);
        assert_eq!(polls.load(Ordering::SeqCst), 3);
    }

    /// An interrupt may come once a poll has seen that there is none, and before the poll
    /// has kept its waker, so that the interrupt finds no waker to wake. That poll sees it
    #[test]
    fn an_interrupt_that_finds_no_waker_yet_is_seen_by_the_poll_that_keeps_one() {
        let interrupt = Arc::new(Interrupt::default());
        // Holds up the poll where it keeps its waker, and the interrupt where it takes them
        let kept = interrupt.wakers.lock();
        let polling = {
            let interrupt = interrupt.clone();
            thread::spawn(move || {
                let mut context = Context::from_waker(Waker::noop());
                interrupt.poll_interrupted(&mut context)
            })
        };
        // Long enough for the poll to have seen that there is no interrupt yet
        thread::sleep(Duration::from_millis(50));
        let interrupting = {
            let interrupt = interrupt.clone();
            thread::spawn(move || interrupt.interrupt())
        };
        while !interrupt.interrupted.load(Ordering::SeqCst) {
            thread::yield_now();
        }
        drop(kept);
        assert!(polling.join().unwrap());
        interrupting.join().unwrap();
    }

    /// Counts how often it was woken
    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A method may wait within several `interruptible()` at once, each polled with a waker of
    /// its own, as in a set of futures that are run together: an interrupt wakes them all
    #[test]
    fn an_interrupt_wakes_every_future_that_waits_for_it() {
        let interrupt = Interrupt::default();
        let woken: [Arc<Woken>; 2] = Default::default();
        for each in &woken {
            let waker = Waker::from(each.clone());
            let mut context = Context::from_waker(&waker);
            // As a future that is polled again, with the same waker
            assert!(!interrupt.poll_interrupted(&mut context));
            assert!(!interrupt.poll_interrupted(&mut context));
        }
        interrupt.interrupt();
        let counts = woken.each_ref().map(|each| each.0.load(Ordering::SeqCst));
        assert_eq!(counts, [1, 1]);
    }

    /// An interrupt may be read before the handler of its request has recorded the request.
    /// On a tokio runtime the handler returns at once, and the session passes the interrupt on
    /// again then. On the session threads the handler returns only once its method has, so the
    /// session is asked to pass the interrupt on again a little later
    #[test]
    fn an_interrupt_of_a_request_that_is_not_recorded_is_passed_on_again() {
        let header = fuse_abi::fuse_in_header::new_zeroed();
        let answer = |adapter: AsyncAdapter<Nothing>| {
            adapter.interrupt(Request::ref_cast(&header), RequestId(7))
        };
        let on_session_threads = answer(AsyncAdapter::on_session_threads(Nothing));
        assert_eq!(on_session_threads, Err(Errno::EAGAIN));
        #[cfg(feature = "tokio")]
        assert_eq!(answer(AsyncAdapter::with_own_runtime(Nothing)), Ok(()));
    }

    /// When the filesystem is destroyed, nothing waits for a request that still runs: it is
    /// interrupted, which drops what its method runs within `interruptible()`. On the session
    /// threads none still runs by then, as the session waits for the handlers, each of which
    /// returns once its method has
    #[cfg(feature = "tokio")]
    #[test]
    fn destroy_interrupts_the_requests_that_still_run() {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);
        let event = || events.recv_timeout(Duration::from_secs(10));

        dispatch(&se, getattr_request(WAITS));
        assert_eq!(event(), Ok(Event::Started));
        // As when the session ends
        let filesystem = se.filesystem.clone();
        let destroying = thread::spawn(move || filesystem.destroy());
        let dropped = event();
        // Should the method not have been dropped, so that the test fails rather than hangs
        let_go.notify_one();
        let destroyed = event();
        destroying.join().unwrap();

        assert_eq!(dropped, Ok(Event::Dropped));
        assert_eq!(destroyed, Ok(Event::Destroyed));
        assert_eq!(reply(&mut kernel), (libc::EINTR, vec![]));
    }

    /// Destroys a `Waiter` while the method of `request` waits where it is not interrupted, and
    /// returns the reply to it: the filesystem is destroyed only once the method was let go
    fn reply_before_destroy(request: AlignedRequest) -> (i32, Vec<u8>) {
        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let (se, mut kernel) = event_loop(fs);
        let event = || events.recv_timeout(Duration::from_secs(10));

        let handled = dispatch_apart(&se, request);
        assert_eq!(event(), Ok(Event::Started));
        // As when the session ends
        let filesystem = se.filesystem.clone();
        let destroying = thread::spawn(move || filesystem.destroy());
        let waited_for = events.recv_timeout(Duration::from_millis(200));
        let_go.notify_one();
        let destroyed = event();
        destroying.join().unwrap();
        handled.join().unwrap();

        assert_eq!(waited_for, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(destroyed, Ok(Event::Destroyed));
        reply(&mut kernel)
    }

    /// A release is completed before the filesystem is destroyed
    #[test]
    fn destroy_waits_for_a_release() {
        assert_eq!(reply_before_destroy(release_request()), (0, vec![]));
    }

    /// A flush is completed before the filesystem is destroyed
    #[test]
    fn destroy_waits_for_a_flush() {
        assert_eq!(reply_before_destroy(flush_request()), (0, vec![]));
    }

    /// A method is waited for before the filesystem is destroyed: what it runs outside of
    /// `interruptible()` is not ended, and it answers the request itself
    #[test]
    fn destroy_waits_for_a_method_to_return() {
        let (error, attr_out) = reply_before_destroy(getattr_request(ANSWERS));
        assert_eq!(error, 0);
        // fuse_attr_out is how long the attributes are valid, then the attributes, inode first
        assert_eq!(attr_out[16..24], ANSWERS.0.to_ne_bytes());
    }

    /// A filesystem that is mounted is initialized with what the kernel offers, and
    /// destroyed when it is unmounted
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mounted_filesystem_is_initialized_and_destroyed() {
        use std::mem::ManuallyDrop;

        let (fs, destroyed) = LockAsker::new(false);
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let bg = Session::new(adapter(fs), tmp.path(), &Config::default())
            .unwrap()
            .spawn()
            .unwrap();
        drop(bg);
        ManuallyDrop::into_inner(tmp);

        let offered = destroyed.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(offered.unwrap().contains(InitFlags::FUSE_POSIX_LOCKS));
    }

    /// A file that is larger than one read is read whole from a mounted filesystem whose
    /// `read` responds with all the rest of the file each time
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_is_read_whole_where_each_read_responds_with_all_the_rest() {
        use std::mem::ManuallyDrop;

        // More than the kernel asks for in one read
        let content: Arc<[u8]> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let lender = adapter(Lender(content.clone()));
        let bg = Session::new(lender, tmp.path(), &Config::default())
            .unwrap()
            .spawn()
            .unwrap();
        let read = std::fs::read(tmp.path().join("file"));
        drop(bg);
        ManuallyDrop::into_inner(tmp);

        let read = read.unwrap();
        assert_eq!(read.len(), content.len());
        assert!(read == *content);
    }

    /// Has `SIGUSR1` handled by a handler that does nothing, without `SA_RESTART`: sent to a
    /// thread, it then interrupts the thread's wait for the reply to a request
    #[cfg(target_os = "linux")]
    fn handle_sigusr1() {
        extern "C" fn on_signal(_: libc::c_int) {}

        // SAFETY: the handler does nothing, so it is async-signal-safe
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(
                libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()),
                0
            );
        }
    }

    /// Lets `SIGUSR1` reach this thread: the test runner may have inherited it blocked
    #[cfg(target_os = "linux")]
    fn unblock_sigusr1() {
        // SAFETY: only changes this thread's signal mask
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
    }

    /// Sends `SIGUSR1` to the thread `tid` of this process, and returns what `tgkill(2)` did
    #[cfg(target_os = "linux")]
    fn signal_thread(tid: u32) -> libc::c_long {
        // SAFETY: plain syscall, signalling a thread of this process
        unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, libc::SIGUSR1) }
    }

    /// A thread that waits for a request of a mounted filesystem is signalled: the kernel
    /// interrupts the request, which ends what its method runs within `interruptible()`, and
    /// the thread's system call fails with `EINTR`
    #[cfg(target_os = "linux")]
    #[test]
    fn a_signal_interrupts_a_request_of_a_mounted_filesystem() {
        use std::mem::ManuallyDrop;

        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let caller_tid = fs.caller.clone();
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let mountpoint = tmp.path().canonicalize().unwrap();
        // Two session threads: on the session threads, the one that runs the method reads no
        // interrupt
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let bg = Session::new(adapter(fs), &mountpoint, &config)
            .unwrap()
            .spawn()
            .unwrap();

        handle_sigusr1();

        let caller = std::thread::spawn({
            let caller_tid = caller_tid.clone();
            move || {
                unblock_sigusr1();
                caller_tid.store(nix::unistd::gettid().as_raw() as u32, Ordering::SeqCst);
                std::fs::metadata(&mountpoint)
            }
        });
        let started = events.recv_timeout(Duration::from_secs(10));
        let signalled = signal_thread(caller_tid.load(Ordering::SeqCst));
        let dropped = events.recv_timeout(Duration::from_secs(10));
        // Should the request not have been interrupted, so that the test fails rather than hangs
        let_go.notify_one();
        let result = caller.join().unwrap();
        drop(bg);
        ManuallyDrop::into_inner(tmp);

        assert_eq!(started, Ok(Event::Started));
        assert_eq!(signalled, 0);
        assert_eq!(dropped, Ok(Event::Dropped));
        assert_eq!(
            result
                .expect_err("the request was interrupted")
                .raw_os_error(),
            Some(libc::EINTR)
        );
    }

    /// A thread that closes a file of a mounted filesystem is signalled while it waits for
    /// the flush: the kernel interrupts the flush, which is completed all the same, and the
    /// `close(2)` succeeds
    #[cfg(target_os = "linux")]
    #[test]
    fn a_signal_does_not_interrupt_a_flush_of_a_mounted_filesystem() {
        use std::mem::ManuallyDrop;
        use std::os::fd::IntoRawFd;

        let (fs, events) = Waiter::new();
        let let_go = fs.let_go.clone();
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let mountpoint = tmp.path().canonicalize().unwrap();
        // Two session threads: on the session threads, the one that runs the method reads no
        // interrupt
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let bg = Session::new(adapter(fs), &mountpoint, &config)
            .unwrap()
            .spawn()
            .unwrap();
        handle_sigusr1();

        let (opened, closer_tid) = mpsc::channel();
        let closer = std::thread::spawn(move || {
            unblock_sigusr1();
            let file = File::open(mountpoint.join("file")).unwrap();
            opened.send(nix::unistd::gettid().as_raw() as u32).unwrap();
            // SAFETY: the descriptor is the file's own, which gives it up
            let closed = unsafe { libc::close(file.into_raw_fd()) };
            (closed, std::io::Error::last_os_error())
        });
        let closer_tid = closer_tid.recv_timeout(Duration::from_secs(10)).unwrap();
        let flushing = events.recv_timeout(Duration::from_secs(10));
        let signalled = signal_thread(closer_tid);
        // Long enough for the interrupt to reach the filesystem. The flush goes on waiting,
        // and nothing else is asked for: the file is released only once it is closed
        let meanwhile = events.recv_timeout(Duration::from_millis(200));
        let_go.notify_one();
        let (closed, error) = closer.join().unwrap();
        // The release waits to be let go as well
        let releasing = events.recv_timeout(Duration::from_secs(10));
        let_go.notify_one();
        drop(bg);
        ManuallyDrop::into_inner(tmp);

        assert_eq!(flushing, Ok(Event::Started));
        assert_eq!(signalled, 0);
        assert_eq!(meanwhile, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(closed, 0, "close(2) failed: {error}");
        assert_eq!(releasing, Ok(Event::Started));
    }
}
