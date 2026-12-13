//! Opening and closing files, and reading, writing and locking through an open file

use std::sync::atomic::Ordering;

use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::F_UNLCK;
use super::Fuse;
use super::FuseResult;
use super::MAX_READ;
use super::OpenFile;
use super::S_IFMT;
use super::S_IFREG;
use super::check_entry;
use super::decode;
use super::flush_in;
use super::lk_in;
use super::nodes::Answer;
use super::release_in;
use crate::ll::fuse_abi::fuse_create_in;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_file_lock;
use crate::ll::fuse_abi::fuse_fsync_in;
use crate::ll::fuse_abi::fuse_lk_out;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_open_in;
use crate::ll::fuse_abi::fuse_open_out;
use crate::ll::fuse_abi::fuse_read_in;
use crate::ll::fuse_abi::fuse_write_in;
use crate::ll::fuse_abi::fuse_write_out;

/// Opening and closing files
impl Fuse {
    /// Opens a file, or with `FUSE_OPENDIR` a directory, for the access `flags` name
    pub(super) fn open(
        &self,
        opcode: fuse_opcode,
        nodeid: u64,
        flags: i32,
    ) -> FuseResult<OpenFile> {
        let arg = fuse_open_in {
            flags,
            open_flags: 0,
        };
        let out: fuse_open_out = decode(&self.call(opcode, nodeid, &[arg.as_bytes()])?)?;
        Ok(OpenFile::new(&out, flags))
    }

    /// Opens a file for O_RDONLY, O_WRONLY or O_RDWR, for the caller to close
    pub(crate) fn open_file(&self, nodeid: u64, flags: i32) -> FuseResult<OpenFile> {
        self.open(fuse_opcode::FUSE_OPEN, nodeid, flags)
    }

    /// Creates a regular file, returning the handle `FUSE_CREATE` opened, to read and write,
    /// for the caller to close. None if the filesystem has no CREATE, and MKNOD made the file
    pub(crate) fn create_open(
        &self,
        dir: u64,
        name: &[u8],
        mode: u32,
        exclusive: bool,
    ) -> FuseResult<(fuse_entry_out, Option<OpenFile>)> {
        self.check_dir(dir)?;
        let mode = S_IFREG | (mode & 0o7777);
        if self.0.no_create.load(Ordering::Relaxed) {
            return Ok((self.mknod(dir, name, mode, 0)?, None));
        }
        let mut flags = libc::O_RDWR | libc::O_CREAT;
        if exclusive {
            flags |= libc::O_EXCL;
        }
        let arg = fuse_create_in {
            flags,
            mode,
            umask: 0,
            open_flags: 0,
        };
        // Noted with the directory locked, as what made the entry. Unlocked once answered:
        // `mknod`, which may follow, locks the directory itself
        let created = self.lock_dir(dir).and_then(|_lock| {
            let args = [arg.as_bytes(), name, b"\0"];
            let reply = self.call(fuse_opcode::FUSE_CREATE, dir, &args)?;
            let entry: fuse_entry_out = decode(&reply)?;
            let open: fuse_open_out =
                decode(reply.get(size_of::<fuse_entry_out>()..).unwrap_or_default())?;
            let opened = OpenFile::new(&open, libc::O_RDWR);
            // As the kernel has it, what CREATE makes is a regular file. The handle opened with
            // anything else, or with an entry the kernel would not take, is released, under the
            // node id answered, which the kernel leaves open
            if check_entry(&entry, false).is_err() || entry.attr.mode & S_IFMT != S_IFREG {
                self.release_file(entry.nodeid, opened);
                return Err(libc::EIO);
            }
            self.note_node(entry.nodeid, &entry.attr, Answer::Made { dir });
            self.track_attr(entry.nodeid, &entry.attr);
            Ok((entry, Some(opened)))
        });
        match created {
            // As the kernel does, and without asking again
            Err(libc::ENOSYS) => {
                self.0.no_create.store(true, Ordering::Relaxed);
                Ok((self.mknod(dir, name, mode, 0)?, None))
            }
            created => created,
        }
    }

    /// Closes a file, as close(2) does: flushed, then released. Returns what the flush answered
    #[cfg(test)]
    pub(crate) fn close_file(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        let flushed = self.flush_file(nodeid, file);
        self.release_file(nodeid, file);
        flushed
    }

    /// Flushes a file that could be written through `file`, the first half of closing it.
    /// What the filesystem answers is how it reports a write it could not complete. One
    /// without FLUSH is not asked again, as the kernel does. Whole: see `call_whole`
    pub(crate) fn flush_file(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if !file.writable() || self.0.no_flush.load(Ordering::Relaxed) {
            return Ok(());
        }
        let arg = flush_in(file);
        match self.call_whole(fuse_opcode::FUSE_FLUSH, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(()),
            Err(libc::ENOSYS) => {
                self.0.no_flush.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }

    /// Releases a file's handle, the second half of closing it, after which it is not used
    pub(crate) fn release_file(&self, nodeid: u64, file: OpenFile) {
        self.release(fuse_opcode::FUSE_RELEASE, nodeid, file);
    }

    /// Closes a file without waiting for the flush, where there is no one to tell how it went.
    /// The handle is still released only once the filesystem has answered the flush
    pub(crate) fn close_file_no_wait(&self, nodeid: u64, file: OpenFile) {
        if !file.writable() || self.0.no_flush.load(Ordering::Relaxed) {
            return self.release_file(nodeid, file);
        }
        let flush = flush_in(file);
        let release = release_in(file);
        let _ = self.0.transport.submit_in_turn(
            self.caller(),
            (fuse_opcode::FUSE_FLUSH, nodeid, flush.as_bytes()),
            (fuse_opcode::FUSE_RELEASE, nodeid, release.as_bytes()),
        );
    }

    /// Posts the release of a file's handle, or with `FUSE_RELEASEDIR` a directory's
    pub(super) fn release(&self, opcode: fuse_opcode, nodeid: u64, file: OpenFile) {
        let arg = release_in(file);
        self.send_no_reply(opcode, nodeid, &[arg.as_bytes()]);
    }
}

/// Reading, writing and locking through an open file
impl Fuse {
    /// Reads up to `count` bytes through `file`, splitting the read into FUSE-sized requests.
    /// Returns the data and whether it ends at the end of the file
    pub(crate) fn read_with(
        &self,
        nodeid: u64,
        file: OpenFile,
        offset: u64,
        count: u32,
    ) -> FuseResult<(Vec<u8>, bool)> {
        let mut data = Vec::new();
        while data.len() < count as usize {
            let request_size = (count - data.len() as u32).min(MAX_READ);
            let mut arg = fuse_read_in::new_zeroed();
            arg.fh = file.fh;
            arg.offset = offset.saturating_add(data.len() as u64);
            arg.size = request_size;
            arg.flags = file.flags;
            let chunk = self.call(fuse_opcode::FUSE_READ, nodeid, &[arg.as_bytes()])?;
            data.extend_from_slice(&chunk[..chunk.len().min(request_size as usize)]);
            // Short reads mean the end of the file, as for the kernel without direct_io. With
            // it, only an empty one does
            if chunk.is_empty() || (chunk.len() < request_size as usize && !file.direct_io) {
                return Ok((data, true));
            }
        }
        Ok((data, false))
    }

    /// Writes all of `data` through `file`, splitting it to the session's `max_write`, with the
    /// node locked throughout, as for one write(2): see `lock_node`
    pub(crate) fn write_with(
        &self,
        nodeid: u64,
        file: OpenFile,
        offset: u64,
        data: &[u8],
    ) -> FuseResult<()> {
        let max_write = self.init_settings()?.max_write as usize;
        let _lock = self.lock_node(nodeid)?;
        self.kill_priv_for_write(nodeid)?;
        let mut written = 0;
        while written < data.len() {
            let chunk = &data[written..data.len().min(written + max_write)];
            let mut arg = fuse_write_in::new_zeroed();
            arg.fh = file.fh;
            arg.offset = i64::try_from(offset + written as u64).map_err(|_| libc::EFBIG)?;
            arg.size = chunk.len() as u32;
            arg.flags = file.flags;
            let out: fuse_write_out =
                decode(&self.call(fuse_opcode::FUSE_WRITE, nodeid, &[arg.as_bytes(), chunk])?)?;
            if out.size == 0 {
                return Err(libc::EIO);
            }
            written += (out.size as usize).min(chunk.len());
        }
        Ok(())
    }

    /// Syncs a file through `file`, as fsync(2) on a descriptor does, with the node locked: see
    /// `lock_node`
    pub(crate) fn fsync_with(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _lock = self.lock_node(nodeid)?;
        self.fsync_locked(nodeid, file)
    }

    /// `fsync_with`, with the node locked by the caller
    pub(super) fn fsync_locked(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut arg = fuse_fsync_in::new_zeroed();
        arg.fh = file.fh;
        match self.call(fuse_opcode::FUSE_FSYNC, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(()),
            Err(libc::ENOSYS) => {
                self.0.no_fsync.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }

    /// Takes or drops (`lock_type` F_UNLCK) a POSIX lock on `start..=end`, without waiting. A
    /// lock is dropped whole: see `call_whole`
    pub(crate) fn setlk(
        &self,
        nodeid: u64,
        fh: u64,
        owner: u64,
        start: u64,
        end: u64,
        lock_type: i32,
    ) -> FuseResult<()> {
        let arg = lk_in(fh, owner, start, end, lock_type);
        let args = [arg.as_bytes()];
        if lock_type == F_UNLCK {
            self.call_whole(fuse_opcode::FUSE_SETLK, nodeid, &args)
        } else {
            self.call(fuse_opcode::FUSE_SETLK, nodeid, &args)
        }
        .map(drop)
    }

    /// The lock that would conflict with `lock_type` on `start..=end`; its type is F_UNLCK if none.
    /// Asked through `fh`, or without one through a cached handle
    pub(crate) fn getlk(
        &self,
        nodeid: u64,
        fh: Option<u64>,
        owner: u64,
        start: u64,
        end: u64,
        lock_type: i32,
    ) -> FuseResult<fuse_file_lock> {
        let cached = match fh {
            Some(_) => None,
            // Whichever the caller may open: testing a lock takes neither permission
            None => Some(
                self.acquire(nodeid, false)
                    .or_else(|_| self.acquire(nodeid, true))?,
            ),
        };
        let fh = fh
            .or(cached.as_ref().map(|cached| cached.file.fh))
            .unwrap_or(0);
        let arg = lk_in(fh, owner, start, end, lock_type);
        let out: fuse_lk_out =
            decode(&self.call(fuse_opcode::FUSE_GETLK, nodeid, &[arg.as_bytes()])?)?;
        Ok(out.lk)
    }
}
