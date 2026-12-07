//! Filesystem operation request
//!
//! A request represents information about a filesystem operation the kernel driver wants us to
//! perform.
//!
//! TODO: This module is meant to go away soon in favor of `ll::Request`.

use std::convert::TryFrom;
use std::path::Path;

use log::debug;
use log::error;

use crate::Filesystem;
use crate::Owner;
use crate::PollNotifier;
use crate::Request;
use crate::channel::ChannelSender;
use crate::forget_one::ForgetOne;
use crate::ll;
use crate::ll::Errno;
use crate::ll::ResponseData;
use crate::ll::ResponseErrno;
use crate::ll::flags::init_flags::InitFlags;
use crate::ll::fuse_abi::fuse_in_header;
use crate::reply::Reply;
use crate::reply::ReplyDirectory;
use crate::reply::ReplyDirectoryPlus;
use crate::reply::ReplyRaw;
use crate::reply::ReplySender;
use crate::session::SessionACL;
use crate::session::SessionEventLoop;

/// Request data structure
#[derive(Debug)]
pub(crate) struct RequestWithSender<'a> {
    /// Channel sender for sending the reply
    ch: ChannelSender,
    /// Parsed request
    pub(crate) request: ll::AnyRequest<'a>,
    /// The header as the filesystem sees it, where that differs from the one on the wire.
    ///
    /// An idmapped mount has no caller ids to report. The kernel already leaves them out of
    /// most requests; the ones it does send ids for are sending the owner for an inode they
    /// create, which is those ids mapped through the mount and so not the caller's. Reporting
    /// them as the caller's would invite a filesystem to decide policy against a mapped id -
    /// letting an idmapping that lands on uid 0 pass a check for root. They reach the
    /// filesystem as an `Owner` argument instead, and the caller reads as unknown here
    masked_header: Option<fuse_in_header>,
}

impl<'a> RequestWithSender<'a> {
    /// Create a new request from the given data
    pub(crate) fn new(
        ch: ChannelSender,
        data: &'a [u8],
        negotiated: InitFlags,
    ) -> Option<RequestWithSender<'a>> {
        let mut request = match ll::AnyRequest::try_from(data) {
            Ok(request) => request,
            Err(err) => {
                error!("{err}");
                return None;
            }
        };
        request.set_negotiated(negotiated);

        // macFUSE has no FUSE_ALLOW_IDMAP
        #[cfg(target_os = "macos")]
        let idmapped = false;
        #[cfg(not(target_os = "macos"))]
        let idmapped = negotiated.contains(InitFlags::FUSE_ALLOW_IDMAP);
        let masked_header = idmapped.then(|| fuse_in_header {
            uid: crate::FUSE_INVALID_UIDGID,
            gid: crate::FUSE_INVALID_UIDGID,
            ..request.header().clone()
        });

        Some(Self {
            ch,
            request,
            masked_header,
        })
    }

    /// Dispatch request to the given filesystem.
    /// This calls the appropriate filesystem operation method for the
    /// request and sends back the returned reply to the kernel
    pub(crate) fn dispatch<FS: Filesystem>(&self, se: &SessionEventLoop<FS>) {
        debug!("{} thread={}", self.request, se.thread_name);
        let Some(_dispatching) = se.filesystem.begin_dispatch() else {
            // destroy() has been called. As libfuse does, refuse whatever the kernel still
            // sends before the connection ends; forgets take no reply
            debug!("{} after destroy(), not dispatched", self.request);
            if !matches!(
                self.request.operation(),
                Ok(ll::Operation::Forget(_) | ll::Operation::BatchForget(_))
            ) {
                self.reply::<ReplyRaw>().send_ll(&ResponseErrno(Errno::EIO));
            }
            return;
        };
        match self.dispatch_req(se) {
            Ok(Some(resp)) => self.reply::<ReplyRaw>().send_ll(&resp),
            Ok(None) => {}
            Err(errno) => self.reply::<ReplyRaw>().send_ll(&ResponseErrno(errno)),
        }
    }

    fn dispatch_req<FS: Filesystem>(
        &self,
        se: &SessionEventLoop<FS>,
    ) -> Result<Option<ResponseData>, Errno> {
        // ENOSYS only for what fuser does not know: to some, such as SETXATTR, the kernel
        // takes it to mean that it need not send them again
        let op = self.request.operation().map_err(|err| match err {
            ll::request::RequestError::UnknownOperation(_) => Errno::ENOSYS,
            _ => Errno::EIO,
        })?;
        // Implement allow_root & access check for auto_unmount
        if (se.allowed == SessionACL::RootAndOwner
            && self.request.uid() != se.session_owner
            && !self.request.uid().is_root())
            || (se.allowed == SessionACL::Owner && self.request.uid() != se.session_owner)
        {
            {
                match op {
                    // Only allow operations that the kernel may issue without a uid set
                    ll::Operation::Init(_)
                    | ll::Operation::Destroy(_)
                    | ll::Operation::Interrupt(_)
                    | ll::Operation::Read(_)
                    | ll::Operation::ReadDir(_)
                    | ll::Operation::BatchForget(_)
                    | ll::Operation::Forget(_)
                    | ll::Operation::Write(_)
                    | ll::Operation::FSync(_)
                    | ll::Operation::FSyncDir(_)
                    | ll::Operation::Release(_)
                    | ll::Operation::ReleaseDir(_) => {}
                    ll::Operation::ReadDirPlus(_) => {}
                    _ => {
                        return Err(Errno::EACCES);
                    }
                }
            }
        }

        let Some(filesystem) = &se.filesystem.fs else {
            // This is handled before dispatch call.
            error!("bug: filesystem must be initialized in dispatch_req");
            return Err(Errno::EIO);
        };

        match op {
            // Filesystem initialization - should not happen after handshake completed
            ll::Operation::Init(_) => {
                error!("Unexpected FUSE_INIT after handshake completed");
                return Err(Errno::EIO);
            }
            ll::Operation::Destroy(_x) => {
                // This is handled before dispatch call.
                return Err(Errno::EIO);
            }

            ll::Operation::Interrupt(_) => {
                // TODO: handle FUSE_INTERRUPT
                // ENOSYS tells the kernel to stop sending interrupts. It accepts a reply to an
                // interrupt only on the device that read the interrupted request, and only while
                // that request is unanswered, so ENOENT here is expected: with clone_fd another
                // worker may have read the request, or it may already have been answered
                let reply = self.reply::<ReplyRaw>();
                match reply.try_send_ll(&ResponseErrno(Errno::ENOSYS)) {
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                        debug!("Interrupt reply not accepted by the kernel: {err}");
                    }
                    Err(err) => error!("Failed to send FUSE reply: {err}"),
                    Ok(()) => {}
                }
                return Ok(None);
            }

            ll::Operation::Lookup(x) => {
                filesystem.lookup(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    self.reply(),
                );
            }
            ll::Operation::Forget(x) => {
                filesystem.forget(self.request_header(), self.request.nodeid(), x.nlookup()); // no reply
            }
            ll::Operation::GetAttr(_attr) => {
                filesystem.getattr(
                    self.request_header(),
                    self.request.nodeid(),
                    _attr.file_handle(),
                    self.reply(),
                );
            }
            ll::Operation::SetAttr(x) => {
                filesystem.setattr(
                    self.request_header(),
                    self.request.nodeid(),
                    x.mode(),
                    x.uid(),
                    x.gid(),
                    x.size(),
                    x.atime(),
                    x.mtime(),
                    x.ctime(),
                    x.file_handle(),
                    x.crtime(),
                    x.chgtime(),
                    x.bkuptime(),
                    x.flags(),
                    x.kill_suid_gid(),
                    self.reply(),
                );
            }
            ll::Operation::ReadLink(_) => {
                filesystem.readlink(self.request_header(), self.request.nodeid(), self.reply());
            }
            ll::Operation::MkNod(x) => {
                filesystem.mknod(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    x.rdev(),
                    self.owner(),
                    self.reply(),
                );
            }
            ll::Operation::MkDir(x) => {
                filesystem.mkdir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    self.owner(),
                    self.reply(),
                );
            }
            ll::Operation::Unlink(x) => {
                filesystem.unlink(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    self.reply(),
                );
            }
            ll::Operation::RmDir(x) => {
                filesystem.rmdir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    self.reply(),
                );
            }
            ll::Operation::SymLink(x) => {
                filesystem.symlink(
                    self.request_header(),
                    self.request.nodeid(),
                    x.link_name().as_ref(),
                    Path::new(x.target()),
                    self.owner(),
                    self.reply(),
                );
            }
            ll::Operation::Rename(x) => {
                // Only macFUSE carries flags on the plain rename opcode. Everywhere else the
                // extended flags arrive via FUSE_RENAME2.
                #[cfg(target_os = "macos")]
                let flags = x.flags();
                #[cfg(not(target_os = "macos"))]
                let flags = crate::RenameFlags::empty();
                filesystem.rename(
                    self.request_header(),
                    self.request.nodeid(),
                    x.src().name.as_ref(),
                    x.dest().dir,
                    x.dest().name.as_ref(),
                    flags,
                    self.whiteout_owner(flags),
                    self.reply(),
                );
            }
            ll::Operation::Link(x) => {
                filesystem.link(
                    self.request_header(),
                    x.inode_no(),
                    self.request.nodeid(),
                    x.dest().name.as_ref(),
                    self.reply(),
                );
            }
            ll::Operation::Open(x) => {
                filesystem.open(
                    self.request_header(),
                    self.request.nodeid(),
                    x.flags(),
                    x.kill_suid_gid(),
                    self.reply(),
                );
            }
            ll::Operation::Read(x) => {
                filesystem.read(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset()?,
                    x.size(),
                    x.flags(),
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Write(x) => {
                filesystem.write(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset()?,
                    x.data(),
                    x.write_flags(),
                    x.flags(),
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Flush(x) => {
                filesystem.flush(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.lock_owner(),
                    self.reply(),
                );
            }
            ll::Operation::Release(x) => {
                filesystem.release(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.flags(),
                    x.lock_owner(),
                    x.flush(),
                    self.reply(),
                );
            }
            ll::Operation::FSync(x) => {
                filesystem.fsync(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.fdatasync(),
                    self.reply(),
                );
            }
            ll::Operation::OpenDir(x) => {
                filesystem.opendir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::ReadDir(x) => {
                filesystem.readdir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset(),
                    ReplyDirectory::new(
                        self.request.unique(),
                        ReplySender::Channel(self.ch.clone()),
                        x.size() as usize,
                    ),
                );
            }
            ll::Operation::ReleaseDir(x) => {
                filesystem.releasedir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::FSyncDir(x) => {
                filesystem.fsyncdir(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.fdatasync(),
                    self.reply(),
                );
            }
            ll::Operation::StatFs(_) => {
                filesystem.statfs(self.request_header(), self.request.nodeid(), self.reply());
            }
            ll::Operation::SetXAttr(x) => {
                // The only flag defined here is FUSE_SETXATTR_ACL_KILL_SGID, which asks
                // the filesystem to drop SGID as part of an ACL update. Filesystem cannot
                // be told about it yet, and acknowledging a request to drop privileges
                // without dropping them would leave SGID set on a file the kernel wanted
                // it cleared on, so refuse the request instead
                if x.setxattr_flags() != 0 {
                    return Err(Errno::ENOTSUP);
                }
                filesystem.setxattr(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name(),
                    x.value(),
                    x.flags(),
                    x.position(),
                    self.reply(),
                );
            }
            ll::Operation::GetXAttr(x) => {
                filesystem.getxattr(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name(),
                    x.size_u32(),
                    self.reply(),
                );
            }
            ll::Operation::ListXAttr(x) => {
                filesystem.listxattr(
                    self.request_header(),
                    self.request.nodeid(),
                    x.size(),
                    self.reply(),
                );
            }
            ll::Operation::RemoveXAttr(x) => {
                filesystem.removexattr(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name(),
                    self.reply(),
                );
            }
            ll::Operation::Access(x) => {
                filesystem.access(
                    self.request_header(),
                    self.request.nodeid(),
                    x.mask(),
                    self.reply(),
                );
            }
            ll::Operation::Create(x) => {
                filesystem.create(
                    self.request_header(),
                    self.request.nodeid(),
                    x.name().as_ref(),
                    x.mode(),
                    x.umask(),
                    x.flags(),
                    x.kill_suid_gid(),
                    self.owner(),
                    self.reply(),
                );
            }
            ll::Operation::GetLk(x) => {
                filesystem.getlk(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.lock_owner(),
                    x.lock().range.0,
                    x.lock().range.1,
                    x.lock().typ,
                    x.lock().pid,
                    self.reply(),
                );
            }
            ll::Operation::SetLk(x) if x.flock() => {
                filesystem.flock(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.lock_owner(),
                    x.lock().typ,
                    x.lock().pid,
                    x.sleep(),
                    self.reply(),
                );
            }
            ll::Operation::SetLk(x) => {
                filesystem.setlk(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.lock_owner(),
                    x.lock().range.0,
                    x.lock().range.1,
                    x.lock().typ,
                    x.lock().pid,
                    x.sleep(),
                    self.reply(),
                );
            }
            ll::Operation::BMap(x) => {
                filesystem.bmap(
                    self.request_header(),
                    self.request.nodeid(),
                    x.block_size(),
                    x.block(),
                    self.reply(),
                );
            }

            ll::Operation::IoCtl(x) => {
                if x.unrestricted() {
                    return Err(Errno::ENOSYS);
                }
                filesystem.ioctl(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.flags(),
                    x.command(),
                    x.in_data(),
                    x.out_size(),
                    self.reply(),
                );
            }
            ll::Operation::Poll(x) => {
                let ph = PollNotifier::new(
                    se.ch.sender(),
                    x.kernel_handle(),
                    se.kernel_capabilities,
                    se.kernel_abi,
                );

                filesystem.poll(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    ph,
                    x.events(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::NotifyReply(_) => {
                // TODO: handle FUSE_NOTIFY_REPLY
                return Err(Errno::ENOSYS);
            }
            ll::Operation::BatchForget(x) => {
                filesystem.batch_forget(
                    self.request_header(),
                    ForgetOne::slice_from_inner(x.nodes()),
                ); // no reply
            }
            ll::Operation::FAllocate(x) => {
                filesystem.fallocate(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset()?,
                    x.len()?,
                    x.mode(),
                    self.reply(),
                );
            }
            ll::Operation::ReadDirPlus(x) => {
                filesystem.readdirplus(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset(),
                    ReplyDirectoryPlus::new(
                        self.request.unique(),
                        ReplySender::Channel(self.ch.clone()),
                        x.size() as usize,
                    ),
                );
            }
            ll::Operation::Rename2(x) => {
                filesystem.rename(
                    self.request_header(),
                    x.from().dir,
                    x.from().name.as_ref(),
                    x.to().dir,
                    x.to().name.as_ref(),
                    x.flags(),
                    self.whiteout_owner(x.flags()),
                    self.reply(),
                );
            }
            ll::Operation::Lseek(x) => {
                filesystem.lseek(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.offset(),
                    x.whence(),
                    self.reply(),
                );
            }
            ll::Operation::CopyFileRange(x) => {
                let (i, o) = (x.src()?, x.dest()?);
                filesystem.copy_file_range(
                    self.request_header(),
                    i.inode,
                    i.file_handle,
                    i.offset,
                    o.inode,
                    o.file_handle,
                    o.offset,
                    x.len(),
                    x.flags(),
                    self.reply(),
                );
            }
            ll::Operation::SyncFs(_x) => {
                filesystem.syncfs(self.request_header(), self.request.nodeid(), self.reply());
            }
            ll::Operation::StatX(x) => {
                filesystem.statx(
                    self.request_header(),
                    self.request.nodeid(),
                    x.file_handle(),
                    x.flags(),
                    x.mask(),
                    self.reply(),
                );
            }
            ll::Operation::TmpFile(x) => {
                filesystem.tmpfile(
                    self.request_header(),
                    self.request.nodeid(),
                    x.mode(),
                    x.umask(),
                    x.flags(),
                    x.kill_suid_gid(),
                    self.owner(),
                    self.reply(),
                );
            }
            #[cfg(target_os = "macos")]
            ll::Operation::SetVolName(x) => {
                filesystem.setvolname(self.request_header(), x.name(), self.reply());
            }
            #[cfg(target_os = "macos")]
            ll::Operation::GetXTimes(x) => {
                filesystem.getxtimes(self.request_header(), x.nodeid(), self.reply());
            }
            #[cfg(target_os = "macos")]
            ll::Operation::Exchange(x) => {
                filesystem.exchange(
                    self.request_header(),
                    x.from().dir,
                    x.from().name.as_ref(),
                    x.to().dir,
                    x.to().name.as_ref(),
                    x.options(),
                    self.reply(),
                );
            }

            ll::Operation::CuseInit(_) => {
                // TODO: handle CUSE_INIT
                return Err(Errno::ENOSYS);
            }
        }
        Ok(None)
    }

    /// Create a reply object for this request that can be passed to the filesystem
    /// implementation and makes sure that a request is replied exactly once
    /// The owner for an inode this request creates.
    ///
    /// On an idmapped mount these are the caller's ids mapped through the mount's idmapping,
    /// which is why they are not the caller's ids; otherwise they are the caller's unchanged.
    fn owner(&self) -> Owner {
        Owner {
            uid: self.request.header().uid,
            gid: self.request.header().gid,
        }
    }

    /// The owner for the inode a `RENAME_WHITEOUT` leaves behind, and `None` for any other
    /// rename, which creates no inode for anyone to own.
    ///
    /// The flags decide this rather than whether ids were sent: off an idmapped mount every
    /// request carries them, so reading them alone would name an owner for renames that
    /// create nothing.
    #[cfg_attr(not(target_os = "linux"), expect(unused_variables))]
    fn whiteout_owner(&self, flags: crate::RenameFlags) -> Option<Owner> {
        // Whiteouts are Linux's; no other platform has a rename that creates an inode
        #[cfg(not(target_os = "linux"))]
        return None;

        #[cfg(target_os = "linux")]
        {
            if !flags.contains(crate::RenameFlags::RENAME_WHITEOUT) {
                return None;
            }
            let owner = self.owner();
            (owner.uid != crate::FUSE_INVALID_UIDGID && owner.gid != crate::FUSE_INVALID_UIDGID)
                .then_some(owner)
        }
    }

    pub(crate) fn reply<T: Reply>(&self) -> T {
        Reply::new(self.request.unique(), ReplySender::Channel(self.ch.clone()))
    }

    /// Returns a Request reference for this request
    #[inline]
    fn request_header(&self) -> &Request {
        Request::ref_cast(self.masked_header.as_ref().unwrap_or(self.request.header()))
    }
}

#[cfg(test)]
mod test {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use nix::unistd::Uid;

    use super::RequestWithSender;
    use crate::Filesystem;
    use crate::InitFlags;
    use crate::channel::Channel;
    use crate::dev_fuse::DevFuse;
    use crate::ll::fuse_abi::fuse_opcode;
    use crate::session::FilesystemHolder;
    use crate::session::SessionACL;
    use crate::session::SessionEventLoop;

    struct NoopFs;
    impl Filesystem for NoopFs {}

    #[repr(C, align(8))]
    struct Aligned([u8; 48]);

    /// The kernel sends FUSE_INTERRUPT with no caller ids, so the session ACL must let it
    /// through: only an ENOSYS reply stops the kernel from sending more
    #[test]
    fn interrupt_is_answered_enosys_on_a_session_not_owned_by_root() {
        let (kernel, device) = UnixStream::pair().unwrap();
        let se = SessionEventLoop {
            thread_name: "test".to_string(),
            ch: Channel::new(Arc::new(DevFuse::new(File::from(OwnedFd::from(device))))),
            filesystem: Arc::new(FilesystemHolder::new(NoopFs)),
            allowed: SessionACL::Owner,
            session_owner: Uid::from_raw(1000),
            negotiated: InitFlags::empty(),
            kernel_capabilities: InitFlags::empty(),
            kernel_abi: None,
        };

        // The kernel numbers an interrupt after the request it interrupts, with the low bit set
        let interrupted: u64 = 6;
        let unique = interrupted | 1;
        let mut data = Aligned([0; 48]);
        data.0[0..4].copy_from_slice(&48u32.to_ne_bytes());
        data.0[4..8].copy_from_slice(&(fuse_opcode::FUSE_INTERRUPT as u32).to_ne_bytes());
        data.0[8..16].copy_from_slice(&unique.to_ne_bytes());
        data.0[40..48].copy_from_slice(&interrupted.to_ne_bytes());
        RequestWithSender::new(se.ch.sender(), &data.0, se.negotiated)
            .unwrap()
            .dispatch(&se);

        let mut reply = [0u8; 16];
        (&kernel).read_exact(&mut reply).unwrap();
        let len = u32::from_ne_bytes(reply[0..4].try_into().unwrap());
        let error = i32::from_ne_bytes(reply[4..8].try_into().unwrap());
        let reply_unique = u64::from_ne_bytes(reply[8..16].try_into().unwrap());
        assert_eq!((len, error, reply_unique), (16, -libc::ENOSYS, unique));
    }
}
