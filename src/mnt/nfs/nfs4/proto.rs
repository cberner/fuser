//! Numbers from RFC 8881: operations and statuses, under the names it gives them.

// Operations: those answered
pub(super) const OP_ACCESS: u32 = 3;
pub(super) const OP_CLOSE: u32 = 4;
pub(super) const OP_COMMIT: u32 = 5;
pub(super) const OP_CREATE: u32 = 6;
pub(super) const OP_DELEGRETURN: u32 = 8;
pub(super) const OP_GETATTR: u32 = 9;
pub(super) const OP_GETFH: u32 = 10;
pub(super) const OP_LINK: u32 = 11;
pub(super) const OP_LOCK: u32 = 12;
pub(super) const OP_LOCKT: u32 = 13;
pub(super) const OP_LOCKU: u32 = 14;
pub(super) const OP_LOOKUP: u32 = 15;
pub(super) const OP_LOOKUPP: u32 = 16;
pub(super) const OP_OPEN: u32 = 18;
pub(super) const OP_OPEN_DOWNGRADE: u32 = 21;
pub(super) const OP_PUTFH: u32 = 22;
pub(super) const OP_PUTPUBFH: u32 = 23;
pub(super) const OP_PUTROOTFH: u32 = 24;
pub(super) const OP_READ: u32 = 25;
pub(super) const OP_READDIR: u32 = 26;
pub(super) const OP_READLINK: u32 = 27;
pub(super) const OP_REMOVE: u32 = 28;
pub(super) const OP_RENAME: u32 = 29;
pub(super) const OP_RESTOREFH: u32 = 31;
pub(super) const OP_SAVEFH: u32 = 32;
pub(super) const OP_SECINFO: u32 = 33;
pub(super) const OP_SETATTR: u32 = 34;
pub(super) const OP_WRITE: u32 = 38;
pub(super) const OP_BACKCHANNEL_CTL: u32 = 40;
pub(super) const OP_BIND_CONN_TO_SESSION: u32 = 41;
pub(super) const OP_EXCHANGE_ID: u32 = 42;
pub(super) const OP_CREATE_SESSION: u32 = 43;
pub(super) const OP_DESTROY_SESSION: u32 = 44;
pub(super) const OP_FREE_STATEID: u32 = 45;
pub(super) const OP_SECINFO_NO_NAME: u32 = 52;
pub(super) const OP_SEQUENCE: u32 = 53;
pub(super) const OP_TEST_STATEID: u32 = 55;
pub(super) const OP_DESTROY_CLIENTID: u32 = 57;
pub(super) const OP_RECLAIM_COMPLETE: u32 = 58;
/// What the result of an operation outside NFSv4.1's is labelled with
pub(super) const OP_ILLEGAL: u32 = 10044;

/// Whether `op` is one of NFSv4.1's: its first is ACCESS and its last RECLAIM_COMPLETE
pub(super) fn is_operation(op: u32) -> bool {
    (OP_ACCESS..=OP_RECLAIM_COMPLETE).contains(&op)
}

/// An nfsstat4
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Status(pub(super) u32);

pub(super) const NFS4_OK: Status = Status(0);
pub(super) const NFS4ERR_PERM: Status = Status(1);
pub(super) const NFS4ERR_NOENT: Status = Status(2);
pub(super) const NFS4ERR_IO: Status = Status(5);
pub(super) const NFS4ERR_NXIO: Status = Status(6);
pub(super) const NFS4ERR_ACCESS: Status = Status(13);
pub(super) const NFS4ERR_EXIST: Status = Status(17);
pub(super) const NFS4ERR_XDEV: Status = Status(18);
pub(super) const NFS4ERR_NOTDIR: Status = Status(20);
pub(super) const NFS4ERR_ISDIR: Status = Status(21);
pub(super) const NFS4ERR_INVAL: Status = Status(22);
pub(super) const NFS4ERR_FBIG: Status = Status(27);
pub(super) const NFS4ERR_NOSPC: Status = Status(28);
pub(super) const NFS4ERR_ROFS: Status = Status(30);
pub(super) const NFS4ERR_MLINK: Status = Status(31);
pub(super) const NFS4ERR_NAMETOOLONG: Status = Status(63);
pub(super) const NFS4ERR_NOTEMPTY: Status = Status(66);
pub(super) const NFS4ERR_DQUOT: Status = Status(69);
pub(super) const NFS4ERR_STALE: Status = Status(70);
pub(super) const NFS4ERR_BADHANDLE: Status = Status(10001);
pub(super) const NFS4ERR_BAD_COOKIE: Status = Status(10003);
pub(super) const NFS4ERR_NOTSUPP: Status = Status(10004);
pub(super) const NFS4ERR_TOOSMALL: Status = Status(10005);
pub(super) const NFS4ERR_BADTYPE: Status = Status(10007);
pub(super) const NFS4ERR_DELAY: Status = Status(10008);
pub(super) const NFS4ERR_DENIED: Status = Status(10010);
pub(super) const NFS4ERR_NOFILEHANDLE: Status = Status(10020);
pub(super) const NFS4ERR_MINOR_VERS_MISMATCH: Status = Status(10021);
pub(super) const NFS4ERR_STALE_CLIENTID: Status = Status(10022);
pub(super) const NFS4ERR_BAD_STATEID: Status = Status(10025);
pub(super) const NFS4ERR_NOT_SAME: Status = Status(10027);
pub(super) const NFS4ERR_SYMLINK: Status = Status(10029);
pub(super) const NFS4ERR_ATTRNOTSUPP: Status = Status(10032);
pub(super) const NFS4ERR_NO_GRACE: Status = Status(10033);
pub(super) const NFS4ERR_BADXDR: Status = Status(10036);
pub(super) const NFS4ERR_LOCKS_HELD: Status = Status(10037);
pub(super) const NFS4ERR_BADOWNER: Status = Status(10039);
pub(super) const NFS4ERR_BADNAME: Status = Status(10041);
pub(super) const NFS4ERR_BAD_RANGE: Status = Status(10042);
pub(super) const NFS4ERR_OP_ILLEGAL: Status = Status(10044);
pub(super) const NFS4ERR_BADSESSION: Status = Status(10052);
pub(super) const NFS4ERR_BADSLOT: Status = Status(10053);
pub(super) const NFS4ERR_SEQ_MISORDERED: Status = Status(10063);
pub(super) const NFS4ERR_SEQUENCE_POS: Status = Status(10064);
pub(super) const NFS4ERR_REP_TOO_BIG: Status = Status(10066);
pub(super) const NFS4ERR_REP_TOO_BIG_TO_CACHE: Status = Status(10067);
pub(super) const NFS4ERR_RETRY_UNCACHED_REP: Status = Status(10068);
pub(super) const NFS4ERR_TOO_MANY_OPS: Status = Status(10070);
pub(super) const NFS4ERR_OP_NOT_IN_SESSION: Status = Status(10071);
pub(super) const NFS4ERR_CLIENTID_BUSY: Status = Status(10074);
pub(super) const NFS4ERR_ENCR_ALG_UNSUPP: Status = Status(10079);
pub(super) const NFS4ERR_NOT_ONLY_OP: Status = Status(10081);
pub(super) const NFS4ERR_WRONG_TYPE: Status = Status(10083);

impl Status {
    /// The status for an errno. NFSv4 has one for most of what a filesystem would reply.
    ///
    /// The macOS client hands a status below NFS4ERR_BADHANDLE to its caller as the errno of
    /// that number, and makes EIO of those above it that it does not act on, NFS4ERR_NOTSUPP
    /// and NFS4ERR_SYMLINK among them. So an errno that only says what went wrong is sent as
    /// it is, though that is no nfsstat4. The rest become NFS4ERR_IO, as do those that client
    /// would act on itself: what fails with EAGAIN or ETIMEDOUT, for one, it tries again
    pub(super) fn of_errno(errno: i32) -> Self {
        match errno {
            libc::EPERM => NFS4ERR_PERM,
            libc::ENOENT => NFS4ERR_NOENT,
            libc::ENXIO => NFS4ERR_NXIO,
            libc::EACCES => NFS4ERR_ACCESS,
            libc::EEXIST => NFS4ERR_EXIST,
            libc::EXDEV => NFS4ERR_XDEV,
            libc::ENOTDIR => NFS4ERR_NOTDIR,
            libc::EISDIR => NFS4ERR_ISDIR,
            libc::EINVAL => NFS4ERR_INVAL,
            libc::EFBIG => NFS4ERR_FBIG,
            libc::ENOSPC => NFS4ERR_NOSPC,
            libc::EROFS => NFS4ERR_ROFS,
            libc::EMLINK => NFS4ERR_MLINK,
            libc::ENAMETOOLONG => NFS4ERR_NAMETOOLONG,
            libc::ENOTEMPTY => NFS4ERR_NOTEMPTY,
            libc::EDQUOT => NFS4ERR_DQUOT,
            libc::ESTALE => NFS4ERR_STALE,
            libc::E2BIG
            | libc::EBADF
            | libc::EDEADLK
            | libc::EBUSY
            | libc::ENODEV
            | libc::ENFILE
            | libc::EMFILE
            | libc::ENOTTY
            | libc::ETXTBSY
            | libc::ESPIPE
            | libc::ERANGE
            | libc::ELOOP
            | libc::ENOLCK
            | libc::ENOSYS
            | libc::ENOTSUP
            | libc::EOVERFLOW
            | libc::EILSEQ
            | libc::ECANCELED => Status(errno as u32),
            // The same number as ENOTSUP elsewhere
            #[cfg(target_os = "macos")]
            libc::EOPNOTSUPP => Status(errno as u32),
            _ => NFS4ERR_IO,
        }
    }
}
