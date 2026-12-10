//! File data: READ, WRITE and COMMIT.
//!
//! I/O that names an open goes through a FUSE handle of that open that can do it. With the
//! anonymous stateid, or an open without one, it goes through a handle the FUSE side keeps for
//! the purpose.

use std::sync::Arc;

use super::super::MAX_IO;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Nfs4;
use super::OFFSET_MAX;
use super::Result;
use super::check_regular;
use super::open::Handle;
use super::proto::NFS4ERR_FBIG;

// stable_how4
const UNSTABLE4: u32 = 0;
const FILE_SYNC4: u32 = 2;

impl Nfs4 {
    pub(super) fn read(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let node = context.file()?;
        let stateid = context.stateid(args)?;
        let offset = args.u64()?;
        let count = args.u32()?.min(MAX_IO);
        // No further than FUSE's signed offsets reach
        let count = u64::from(count).min(OFFSET_MAX.saturating_sub(offset)) as u32;
        let open = self.file_open_handle(stateid, node, false)?;
        let (data, eof) = match &open {
            // Where they end, and beyond, no file has data
            _ if offset >= OFFSET_MAX => (Vec::new(), true),
            Some(handle) => self.fuse.read_with(node, handle.file, offset, count)?,
            None => self.fuse.read(node, offset, count)?,
        };
        out.put_bool(eof);
        out.put_opaque(&data);
        Ok(())
    }

    pub(super) fn write(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let node = context.file()?;
        let stateid = context.stateid(args)?;
        let offset = args.u64()?;
        let stable = args.u32()?;
        let data = args.opaque()?;
        // Beyond what FUSE's signed offsets reach, which the kernel would refuse likewise
        if offset > OFFSET_MAX - data.len() as u64 {
            return Err(NFS4ERR_FBIG.into());
        }
        let open = self.file_open_handle(stateid, node, true)?;
        // As it is before the write: should what is written be lost before this is answered,
        // the COMMIT's differs from it
        let verifier = self.write_verifier();
        // Unstable, or synced by the filesystem through the handle it was written through
        let sync = stable != UNSTABLE4;
        match &open {
            Some(handle) => {
                self.fuse.write_with(node, handle.file, offset, data)?;
                if sync {
                    self.fuse.fsync_with(node, handle.file)?;
                }
            }
            None if sync => self.fuse.write_synced(node, offset, data)?,
            None => self.fuse.write(node, offset, data)?,
        }
        out.put_u32(data.len() as u32);
        out.put_u32(if sync { FILE_SYNC4 } else { UNSTABLE4 });
        out.put_fixed(&verifier);
        Ok(())
    }

    /// The handle that READ, or with `write` WRITE, goes through of the open it names, as
    /// `open_handle` finds it. The node must be a regular file, as `check_regular` has it,
    /// though an open names it: the filesystem may since have answered that the open's node is
    /// of another type, as when the file's id went to a directory. The stateid is not refused,
    /// which would have the client recover its state
    fn file_open_handle(
        &self,
        id: Option<u64>,
        node: u64,
        write: bool,
    ) -> Result<Option<Arc<Handle>>> {
        let open = self.open_handle(id, node, write)?;
        check_regular(self.fuse.file_type(node))?;
        Ok(open)
    }

    /// What WRITE and COMMIT answer with, for a client to tell that writes it has yet to commit
    /// may be lost, and send them again: it changes when they may be. Here, when a handle that
    /// was written through is released although the filesystem failed to sync it
    fn write_verifier(&self) -> [u8; 8] {
        let lost = self.fuse.writes_lost();
        u64::from_be_bytes(self.verifier)
            .wrapping_add(lost)
            .to_be_bytes()
    }

    /// COMMIT: syncs the file through every handle that may have written it, which is where a
    /// filesystem may hold what was written: those opened to write it, and those the FUSE
    /// side keeps for writes made without an open
    pub(super) fn commit(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        // The range to commit: all of the file is
        args.u64()?;
        args.u32()?;
        let node = self.regular_file(context)?;
        let opened = self.writable_handles(node);
        for handle in &opened {
            self.fuse.fsync_with(node, handle.file)?;
        }
        let synced_cached = self.fuse.fsync_cached(node)?;
        // Nothing wrote it through this server, as far as it remembers: synced all the same
        if opened.is_empty() && !synced_cached {
            self.fuse.fsync(node)?;
        }
        out.put_fixed(&self.write_verifier());
        Ok(())
    }
}
