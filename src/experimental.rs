#![allow(missing_docs, missing_debug_implementations)]

use std::ffi::OsStr;
use std::sync::Arc;
use std::time::Duration;

use crate::Errno;
use crate::FileAttr;
use crate::FileHandle;
use crate::FileType;
use crate::Filesystem;
use crate::FopenFlags;
use crate::Forget;
use crate::Generation;
use crate::INodeNo;
use crate::LockOwner;
use crate::OpenFlags;
use crate::ReplyAttr;
use crate::ReplyData;
use crate::ReplyDirectory;
use crate::ReplyEmpty;
use crate::ReplyEntry;
use crate::ReplyOpen;
use crate::Request;
use crate::RequestId;

pub type Result<T> = std::result::Result<T, Errno>;

/// Standard request context for all filesystem operations
pub struct RequestContext {
    uid: Option<u32>,
    gid: Option<u32>,
    pid: u32,
    request_id: RequestId,
}

impl RequestContext {
    fn new(uid: Option<u32>, gid: Option<u32>, pid: u32, request_id: RequestId) -> Self {
        Self {
            uid,
            gid,
            pid,
            request_id,
        }
    }

    /// The user making the request, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    pub fn user_id(&self) -> Option<u32> {
        self.uid
    }

    /// The group the user belongs to, or `None` where the kernel withheld it. See
    /// [`Request::uid`] for when that is
    pub fn group_id(&self) -> Option<u32> {
        self.gid
    }

    /// The process ID of the process that made the request
    pub fn process_id(&self) -> u32 {
        self.pid
    }

    /// The unique ID of the request
    pub fn request_id(&self) -> RequestId {
        self.request_id
    }
}

impl From<&Request> for RequestContext {
    fn from(req: &Request) -> Self {
        Self::new(req.uid(), req.gid(), req.pid(), req.unique())
    }
}

pub struct DirEntListBuilder<'a> {
    entries: &'a mut ReplyDirectory,
}

impl DirEntListBuilder<'_> {
    /// Add an entry to the directory reply buffer. Returns true if the buffer is full.
    /// A transparent offset value can be provided for each entry. The kernel uses these
    /// value to request the next entries in further readdir calls
    #[must_use]
    pub fn add<T: AsRef<OsStr>>(
        &mut self,
        ino: INodeNo,
        offset: u64,
        kind: FileType,
        name: T,
    ) -> bool {
        self.entries.add(ino, offset, kind, name)
    }

    /// Bytes still available for entries in this reply.
    ///
    /// Before any entry is added this is the buffer size the kernel asked for, which lets
    /// a filesystem size a batch of work up front rather than discovering the limit only
    /// when [`add()`](Self::add) reports the buffer full. Each entry costs its name plus a
    /// fixed header, padded for alignment, so this is a budget rather than an entry count;
    /// `add()` remains the authority on whether a particular entry fits.
    pub fn remaining_capacity(&self) -> usize {
        self.entries.remaining_capacity()
    }
}

/// Response from [`AsyncFilesystem::lookup`]
#[derive(Debug)]
pub struct LookupResponse {
    ttl: Duration,
    attr: FileAttr,
    generation: Generation,
}

impl LookupResponse {
    /// `ttl` is the time for which this response may be cached
    /// `attr` is the attributes of the file
    /// `generation`
    pub fn new(ttl: Duration, attr: FileAttr, generation: Generation) -> Self {
        Self {
            ttl,
            attr,
            generation,
        }
    }
}

/// Response from [`AsyncFilesystem::lookup`]
#[derive(Debug)]
pub struct GetAttrResponse {
    ttl: Duration,
    attr: FileAttr,
}

impl GetAttrResponse {
    pub fn new(ttl: Duration, attr: FileAttr) -> Self {
        Self { ttl, attr }
    }
}

/// Response from [`AsyncFilesystem::open`] and [`AsyncFilesystem::opendir`]
#[derive(Debug)]
pub struct OpenResponse {
    file_handle: FileHandle,
    flags: FopenFlags,
}

impl OpenResponse {
    /// `file_handle` is given to every later request on this open file or directory, up to
    /// and including its release. A filesystem that keeps nothing per open can use any value
    /// `flags` say how the kernel is to treat it, such as whether to cache its data
    ///
    /// # Panics
    /// When `flags` contains `FOPEN_PASSTHROUGH`, which the async API does not support yet.
    pub fn new(file_handle: FileHandle, flags: FopenFlags) -> Self {
        assert!(
            !flags.contains(FopenFlags::FOPEN_PASSTHROUGH),
            "the async API does not support passthrough"
        );
        Self { file_handle, flags }
    }
}

/// Adapter to allow running an [`AsyncFilesystem`] with tokio's runtime.
#[derive(Debug)]
pub struct TokioAdapter<T: AsyncFilesystem> {
    inner: Arc<T>,
    runtime: tokio::runtime::Runtime,
}

impl<T: AsyncFilesystem> TokioAdapter<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
            runtime: tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        }
    }
}

impl<T: AsyncFilesystem + Send + Sync + 'static> Filesystem for TokioAdapter<T> {
    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let context: RequestContext = req.into();
        let name = name.to_os_string();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            match inner.lookup(&context, parent, &name).await {
                Ok(LookupResponse {
                    ttl,
                    attr,
                    generation,
                }) => reply.entry(&ttl, &attr, generation),
                Err(e) => reply.error(e),
            }
        });
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            inner.forget(&[Forget::new(ino, nlookup)]).await;
        });
    }

    fn batch_forget(&self, _req: &Request, nodes: &[Forget]) {
        // The request's buffer is reused once this returns
        let forgets = nodes.to_vec();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            inner.forget(&forgets).await;
        });
    }

    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            match inner.getattr(&context, ino, fh).await {
                Ok(GetAttrResponse { ttl, attr }) => reply.attr(&ttl, &attr),
                Err(e) => reply.error(e),
            }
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
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            match inner.open(&context, ino, flags, kill_suid_gid).await {
                Ok(OpenResponse { file_handle, flags }) => reply.opened(file_handle, flags),
                Err(e) => reply.error(e),
            }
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
        self.runtime.spawn(async move {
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
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            let mut buf = vec![];
            match inner
                .read(&context, ino, fh, offset, size, flags, lock_owner, &mut buf)
                .await
            {
                Ok(()) => reply.data(&buf),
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
        mut reply: ReplyDirectory,
    ) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            let builder = DirEntListBuilder {
                entries: &mut reply,
            };
            match inner.readdir(&context, ino, fh, offset, builder).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let context: RequestContext = req.into();
        let inner = self.inner.clone();
        self.runtime.spawn(async move {
            match inner.opendir(&context, ino, flags).await {
                Ok(OpenResponse { file_handle, flags }) => reply.opened(file_handle, flags),
                Err(e) => reply.error(e),
            }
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
        self.runtime.spawn(async move {
            match inner.releasedir(ino, fh, flags).await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }
}

/// Experimental async API. Expect this to change in the future
#[async_trait::async_trait]
#[allow(clippy::too_many_arguments)]
pub trait AsyncFilesystem: Send + Sync + 'static {
    async fn lookup(
        &self,
        context: &RequestContext,
        parent: INodeNo,
        name: &OsStr,
    ) -> Result<LookupResponse>;

    /// Give back lookups of inodes.
    ///
    /// Each successful [`lookup`](Self::lookup) adds one to the kernel's count of lookups of
    /// that inode, and the kernel may use the inode until it has given all of them back. Each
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
    async fn forget(&self, _forgets: &[Forget]) {}

    async fn getattr(
        &self,
        context: &RequestContext,
        ino: INodeNo,
        file_handle: Option<FileHandle>,
    ) -> Result<GetAttrResponse>;

    /// Open a file.
    ///
    /// The handle in the response is given to every later request on the open file, up to
    /// its [`release`](Self::release). `flags` are those the file was opened with.
    /// `kill_suid_gid` asks for the file's suid and sgid bits to be cleared, as
    /// [`Filesystem::open`] describes, which also says what answering `ENOSYS` does.
    ///
    /// The default opens every file, with handle 0 and no flags.
    async fn open(
        &self,
        _context: &RequestContext,
        _ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
    ) -> Result<OpenResponse> {
        Ok(OpenResponse::new(FileHandle(0), FopenFlags::empty()))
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
    async fn release(
        &self,
        _ino: INodeNo,
        _file_handle: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn read(
        &self,
        context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        lock: Option<LockOwner>,
        out_data: &mut Vec<u8>,
    ) -> Result<()>;

    /// Use the builder to construct a directory listing and then return it.
    /// Be sure to check if the builder has become full
    async fn readdir(
        &self,
        context: &RequestContext,
        ino: INodeNo,
        file_handle: FileHandle,
        offset: u64,
        builder: DirEntListBuilder<'_>,
    ) -> Result<()>;

    /// Open a directory.
    ///
    /// The handle in the response is given to every later request on the open directory, up
    /// to its [`releasedir`](Self::releasedir). A filesystem whose directories can change
    /// while they are read needs one to list them consistently. `flags` are those the
    /// directory was opened with. [`Filesystem::opendir`] says what answering `ENOSYS` does.
    ///
    /// The default opens every directory, with handle 0 and no flags.
    async fn opendir(
        &self,
        _context: &RequestContext,
        _ino: INodeNo,
        _flags: OpenFlags,
    ) -> Result<OpenResponse> {
        Ok(OpenResponse::new(FileHandle(0), FopenFlags::empty()))
    }

    /// Release an open directory. Each [`opendir`](Self::opendir) is followed by exactly one
    /// release.
    ///
    /// `flags` are those the directory was opened with. There is no [`RequestContext`],
    /// because the kernel names no caller for a release.
    ///
    /// The default does nothing.
    async fn releasedir(
        &self,
        _ino: INodeNo,
        _file_handle: FileHandle,
        _flags: OpenFlags,
    ) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;

    use super::*;
    use crate::InitFlags;
    use crate::SessionACL;
    use crate::channel::Channel;
    use crate::dev_fuse::DevFuse;
    use crate::interrupt::InFlight;
    use crate::ll::fuse_abi::fuse_opcode;
    use crate::request::RequestWithSender;
    use crate::session::FilesystemHolder;
    use crate::session::SessionEventLoop;

    /// Sends on what each `forget` was called with
    struct ForgetRecorder(mpsc::Sender<Vec<(INodeNo, u64)>>);

    #[async_trait::async_trait]
    impl AsyncFilesystem for ForgetRecorder {
        async fn lookup(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: &OsStr,
        ) -> Result<LookupResponse> {
            Err(Errno::ENOSYS)
        }

        async fn getattr(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<GetAttrResponse> {
            Err(Errno::ENOSYS)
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
            _: &mut Vec<u8>,
        ) -> Result<()> {
            Err(Errno::ENOSYS)
        }

        async fn readdir(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: u64,
            _: DirEntListBuilder<'_>,
        ) -> Result<()> {
            Err(Errno::ENOSYS)
        }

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

    #[async_trait::async_trait]
    impl AsyncFilesystem for HandleRecorder {
        async fn lookup(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: &OsStr,
        ) -> Result<LookupResponse> {
            Err(Errno::ENOSYS)
        }

        async fn getattr(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: Option<FileHandle>,
        ) -> Result<GetAttrResponse> {
            Err(Errno::ENOSYS)
        }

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

        async fn read(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: u64,
            _: u32,
            _: OpenFlags,
            _: Option<LockOwner>,
            _: &mut Vec<u8>,
        ) -> Result<()> {
            Err(Errno::ENOSYS)
        }

        async fn readdir(
            &self,
            _: &RequestContext,
            _: INodeNo,
            _: FileHandle,
            _: u64,
            _: DirEntListBuilder<'_>,
        ) -> Result<()> {
            Err(Errno::ENOSYS)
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

    #[repr(C, align(8))]
    struct AlignedRequest([u8; 80]);

    /// A request for `nodeid` with the arguments `words`, as the kernel would send it
    fn raw_request(opcode: fuse_opcode, nodeid: u64, words: &[u64]) -> AlignedRequest {
        static UNIQUE: AtomicU64 = AtomicU64::new(1);
        let len = 40 + 8 * words.len();
        let mut data = AlignedRequest([0; 80]);
        data.0[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        data.0[4..8].copy_from_slice(&(opcode as u32).to_ne_bytes());
        data.0[8..16].copy_from_slice(&UNIQUE.fetch_add(1, Ordering::Relaxed).to_ne_bytes());
        data.0[16..24].copy_from_slice(&nodeid.to_ne_bytes());
        for (i, word) in words.iter().enumerate() {
            data.0[40 + 8 * i..48 + 8 * i].copy_from_slice(&word.to_ne_bytes());
        }
        data
    }

    /// Two 32-bit fields that share a word of a request's arguments
    fn pair(first: u32, second: u32) -> u64 {
        let bytes = [first.to_ne_bytes(), second.to_ne_bytes()].concat();
        u64::from_ne_bytes(bytes.try_into().unwrap())
    }

    /// An event loop that serves `fs`, and the kernel's end of its connection
    fn event_loop<T: AsyncFilesystem>(fs: T) -> (SessionEventLoop<TokioAdapter<T>>, UnixStream) {
        let (kernel, device) = UnixStream::pair().unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let ch = Channel::new(Arc::new(DevFuse::new(File::from(OwnedFd::from(device)))));
        let se = SessionEventLoop {
            thread_name: "test".to_string(),
            in_flight: Arc::new(InFlight::new([ch.sender()])),
            index: 0,
            ch,
            filesystem: Arc::new(FilesystemHolder::new(TokioAdapter::new(fs))),
            allowed: SessionACL::All,
            session_owner: nix::unistd::Uid::from_raw(0),
            negotiated: InitFlags::empty(),
            kernel_capabilities: InitFlags::empty(),
            kernel_abi: None,
        };
        (se, kernel)
    }

    fn dispatch<T: AsyncFilesystem>(
        se: &SessionEventLoop<TokioAdapter<T>>,
        request: AlignedRequest,
    ) {
        let len = u32::from_ne_bytes(request.0[0..4].try_into().unwrap()) as usize;
        RequestWithSender::new(se.ch.sender(), &request.0[..len], se.negotiated)
            .unwrap()
            .dispatch(se);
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

    /// The handle and flags of the next reply, which is to an open that succeeded
    fn opened(kernel: &mut UnixStream) -> (FileHandle, FopenFlags) {
        let (error, body) = reply(kernel);
        assert_eq!(error, 0);
        let handle = u64::from_ne_bytes(body[0..8].try_into().unwrap());
        let flags = u32::from_ne_bytes(body[8..12].try_into().unwrap());
        (FileHandle(handle), FopenFlags::from_bits_retain(flags))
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
        let (se, mut kernel) = event_loop(ForgetRecorder(mpsc::channel().0));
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

    #[test]
    #[should_panic(expected = "passthrough")]
    fn open_response_refuses_passthrough() {
        OpenResponse::new(FileHandle(0), FopenFlags::FOPEN_PASSTHROUGH);
    }
}
