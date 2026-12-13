#![allow(missing_docs, missing_debug_implementations)]

use std::ffi::OsStr;
use std::sync::Arc;
use std::time::Duration;

use crate::Errno;
use crate::FileAttr;
use crate::FileHandle;
use crate::FileType;
use crate::Filesystem;
use crate::Forget;
use crate::Generation;
use crate::INodeNo;
use crate::LockOwner;
use crate::OpenFlags;
use crate::ReplyAttr;
use crate::ReplyData;
use crate::ReplyDirectory;
use crate::ReplyEntry;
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
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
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

    #[repr(C, align(8))]
    struct AlignedRequest([u8; 80]);

    /// A request for `nodeid` with the arguments `words`, as the kernel would send it
    fn raw_request(opcode: fuse_opcode, nodeid: u64, words: &[u64]) -> AlignedRequest {
        let len = 40 + 8 * words.len();
        let mut data = AlignedRequest([0; 80]);
        data.0[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
        data.0[4..8].copy_from_slice(&(opcode as u32).to_ne_bytes());
        data.0[8..16].copy_from_slice(&1u64.to_ne_bytes()); // unique
        data.0[16..24].copy_from_slice(&nodeid.to_ne_bytes());
        for (i, word) in words.iter().enumerate() {
            data.0[40 + 8 * i..48 + 8 * i].copy_from_slice(&word.to_ne_bytes());
        }
        data
    }

    /// The kernel's two ways to forget both reach the one method, the first as a batch of one
    #[test]
    fn single_and_batched_forgets_reach_forget() {
        let (sender, forgotten) = mpsc::channel();
        let (_kernel, device) = UnixStream::pair().unwrap();
        let ch = Channel::new(Arc::new(DevFuse::new(File::from(OwnedFd::from(device)))));
        let se = SessionEventLoop {
            thread_name: "test".to_string(),
            in_flight: Arc::new(InFlight::new([ch.sender()])),
            index: 0,
            ch,
            filesystem: Arc::new(FilesystemHolder::new(TokioAdapter::new(ForgetRecorder(
                sender,
            )))),
            allowed: SessionACL::All,
            session_owner: nix::unistd::Uid::from_raw(0),
            negotiated: InitFlags::empty(),
            kernel_capabilities: InitFlags::empty(),
            kernel_abi: None,
        };
        let dispatch = |request: AlignedRequest| {
            let len = u32::from_ne_bytes(request.0[0..4].try_into().unwrap()) as usize;
            RequestWithSender::new(se.ch.sender(), &request.0[..len], se.negotiated)
                .unwrap()
                .dispatch(&se);
            forgotten.recv_timeout(Duration::from_secs(10)).unwrap()
        };

        // fuse_forget_in is the count alone, the inode being the header's
        let single = dispatch(raw_request(fuse_opcode::FUSE_FORGET, 7, &[3]));
        assert_eq!(single, [(INodeNo(7), 3)]);

        // fuse_batch_forget_in is how many there are and padding, in one word of 64 bits
        let count = u64::from_ne_bytes([2u32.to_ne_bytes(), [0; 4]].concat().try_into().unwrap());
        let batch = dispatch(raw_request(
            fuse_opcode::FUSE_BATCH_FORGET,
            0,
            &[count, 8, 1, 9, 5],
        ));
        assert_eq!(batch, [(INodeNo(8), 1), (INodeNo(9), 5)]);
    }
}
