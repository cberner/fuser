//! What unmounts the filesystem once this process has gone, where `MountOption::AutoUnmount`
//! asks for that, as fusermount3 does on Linux: a process forked from this one, without exec,
//! which waits for its end of a pipe to close, then unmounts the filesystem by force. The other
//! end only this process holds, as it is closed on exec, so the kernel closes it as the process
//! finishes exiting: killed, in a crash, or through `std::process::exit`, which drops nothing.
//! The kernel closes a process's descriptors from the highest down, so that end is kept as high
//! as the process's limit on them allows, up to 1023: a file open on the filesystem below it is
//! closed after it, and that close, which waits on the filesystem, ends once the watcher has
//! unmounted it. An exit that waits on the filesystem before the pipe is closed, as for a thread
//! inside an open, close or lock there, which no signal interrupts, or for a file open there
//! above the pipe, waits until macOS drops the mount, or someone unmounts it by force. A child
//! that the process forks without exec holds the pipe too, and so keeps the filesystem mounted
//! until it ends.
//!
//! The process may run other threads, which may hold any lock as it forks: so the watcher makes
//! system calls alone, into memory allocated before the fork or mapped since, and never returns.
//! It sets every signal's handler back to the default but for those that end a job, which it
//! ignores, leaves the process's session, so that signals sent to its group, as on Ctrl-C, miss
//! it, and closes every other descriptor, so that it holds no file, socket or directory open. As
//! any process forked without exec, it keeps the pages of memory that the process had then, as
//! the process changes them, and the files that the process had mapped into memory stay mapped,
//! and so in use, until the watcher ends.
//!
//! unmount(2) takes a path, and unmounts whatever is mounted there last. So the watcher unmounts
//! the filesystem only while the mount table lists it last on its mount point, as getfsstat(2)
//! reads the table without asking anything of a filesystem, which for this one would wait on a
//! server that has gone. It leaves a filesystem mounted over it alone, reading the table again
//! every two seconds until that has gone, and ends once the table lists the filesystem nowhere.
//! One mounted over it between the reading and the unmount is unmounted in its place: only root
//! may unmount a filesystem by its id.

#[cfg(fuser_mount_impl = "nfs")]
use std::ffi::CStr;
#[cfg(fuser_mount_impl = "nfs")]
use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::time::Duration;
use std::time::Instant;

use nix::errno::Errno;
use nix::fcntl::FcntlArg;
use nix::fcntl::FdFlag;
use nix::fcntl::fcntl;

/// How long the watcher waits before it reads the mount table again
#[cfg(fuser_mount_impl = "nfs")]
pub(super) const INTERVAL: Duration = Duration::from_secs(2);
/// The highest descriptor that the pipe is kept at, plus one: above the files of most
/// processes, and low enough that the process's table of descriptors stays small
const DESCRIPTORS: RawFd = 1024;
/// How long a dropped watcher waits for its process to end once killed
const KILL_WAIT: Duration = Duration::from_secs(5);

/// What the mount table says of the filesystem
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Listed {
    /// Mounted last on its mount point, which thus names it
    Last,
    /// Under another filesystem mounted on its mount point since
    Covered,
    /// Not mounted
    Gone,
}

/// What `mounts`, each a mount point and what is mounted there in the order they were mounted,
/// say of the mount of `source` on `mountpoint`
fn listed<'a, M>(mounts: M, source: &[u8], mountpoint: &[u8]) -> Listed
where
    M: DoubleEndedIterator<Item = (&'a [u8], &'a [u8])> + Clone,
{
    let ours = |(on, from): (&[u8], &[u8])| on == mountpoint && from == source;
    let mut on_mountpoint = mounts.filter(|&(on, _)| on == mountpoint);
    if on_mountpoint.clone().next_back().is_some_and(ours) {
        Listed::Last
    } else if on_mountpoint.any(ours) {
        Listed::Covered
    } else {
        Listed::Gone
    }
}

/// What the watcher reads the mount table and unmounts with, once this process has gone. Run in
/// the forked process: so it only makes system calls, and allocates nothing
pub(super) trait Table {
    /// What the table says of the filesystem; None where it cannot be read
    fn listed(&mut self) -> Option<Listed>;
    /// Unmounts what the filesystem's mount point names, by force. Whether it did is seen when
    /// the table is read next
    fn unmount(&mut self);
}

/// The kernel's mount table, read with getfsstat(2)
#[cfg(fuser_mount_impl = "nfs")]
#[derive(Debug)]
pub(super) struct KernelTable {
    source: CString,
    mountpoint: CString,
    room: Room,
}

#[cfg(fuser_mount_impl = "nfs")]
impl KernelTable {
    /// For the mount of `source` on `mountpoint`, as the table names them
    pub(super) fn new(source: &str, mountpoint: &CStr) -> io::Result<Self> {
        let source =
            CString::new(source).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(Self {
            source,
            mountpoint: mountpoint.to_owned(),
            room: Room::new().ok_or_else(io::Error::last_os_error)?,
        })
    }
}

#[cfg(fuser_mount_impl = "nfs")]
impl Table for KernelTable {
    fn listed(&mut self) -> Option<Listed> {
        let count = match self.room.read() {
            Some(count) => count,
            // More mounts than there is room for: read again into room made for them
            None => {
                self.room = Room::new()?;
                self.room.read()?
            }
        };
        fn name(field: &[libc::c_char]) -> &[u8] {
            // SAFETY: the field's own bytes, as c_char has the size of u8
            let bytes = unsafe { std::slice::from_raw_parts(field.as_ptr().cast(), field.len()) };
            CStr::from_bytes_until_nul(bytes).map_or(bytes, CStr::to_bytes)
        }
        let mounts = self.room.mounts(count).iter();
        let mounts = mounts.map(|fs| (name(&fs.f_mntonname[..]), name(&fs.f_mntfromname[..])));
        let (source, mountpoint) = (self.source.to_bytes(), self.mountpoint.to_bytes());
        Some(listed(mounts, source, mountpoint))
    }

    fn unmount(&mut self) {
        // SAFETY: a NUL-terminated path
        unsafe { libc::unmount(self.mountpoint.as_ptr(), libc::MNT_FORCE) };
    }
}

/// Room for the mount table, mapped rather than allocated, so that the watcher can make more
#[cfg(fuser_mount_impl = "nfs")]
#[derive(Debug)]
struct Room {
    start: std::ptr::NonNull<libc::statfs>,
    len: usize,
}

#[cfg(fuser_mount_impl = "nfs")]
impl Room {
    /// Room for twice as many mounts as there are, and a few more
    fn new() -> Option<Self> {
        // SAFETY: with a null buffer getfsstat only counts the mounts
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        Self::of(2 * usize::try_from(count).ok()? + 16)
    }

    /// Room for `len` mounts
    fn of(len: usize) -> Option<Self> {
        // SAFETY: a new private mapping, which nothing else uses
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len * size_of::<libc::statfs>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return None;
        }
        Some(Self {
            start: std::ptr::NonNull::new(start.cast())?,
            len,
        })
    }

    /// Reads the table, and says how many mounts it lists, unless it may list more than fit
    fn read(&mut self) -> Option<usize> {
        let size = libc::c_int::try_from(self.len * size_of::<libc::statfs>()).ok()?;
        // SAFETY: the room holds `size` bytes, and getfsstat writes at most that
        let count = unsafe { libc::getfsstat(self.start.as_ptr(), size, libc::MNT_NOWAIT) };
        usize::try_from(count)
            .ok()
            .filter(|&count| count < self.len)
    }

    /// The first `count` mounts that the table was read as, as many as `read` said it lists
    fn mounts(&self, count: usize) -> &[libc::statfs] {
        // SAFETY: getfsstat wrote that many, within the room
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), count.min(self.len)) }
    }
}

#[cfg(fuser_mount_impl = "nfs")]
impl Drop for Room {
    fn drop(&mut self) {
        // SAFETY: mapped by `of`, and not used after
        unsafe {
            libc::munmap(
                self.start.as_ptr().cast(),
                self.len * size_of::<libc::statfs>(),
            )
        };
    }
}

/// A process that unmounts the filesystem once this one has gone, unless dropped first
#[derive(Debug)]
pub(super) struct ExitWatcher {
    pid: libc::pid_t,
    /// The pipe's end that this process holds, whose closing the watcher waits for
    input: Option<OwnedFd>,
}

impl ExitWatcher {
    /// Forks the watcher, which once this process has gone unmounts the filesystem as `table`
    /// lists it, reading it again every `interval` until it lists the filesystem nowhere
    pub(super) fn spawn(mut table: impl Table, interval: Duration) -> io::Result<Self> {
        // With no pipe2 on macOS, a program that another thread starts meanwhile may hold an end
        let (output, input) = nix::unistd::pipe()?;
        for end in [&output, &input] {
            fcntl(end, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        }
        // SAFETY: no pointers
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        // Past every descriptor that may be open: none is at or above the process's limit on
        // them but where it was lowered since they were opened, which macOS lists, and the pipe
        // is below `DESCRIPTORS`, which is closed up to where that is unknown
        let descriptors = RawFd::try_from(limit).map_or(RawFd::MAX, |limit| limit.max(DESCRIPTORS));
        let interval = libc::timespec {
            tv_sec: interval.as_secs().try_into().unwrap_or(i32::MAX.into()),
            // Under a billion, which a c_long holds wherever it is 32 bits
            tv_nsec: i32::try_from(interval.subsec_nanos()).map_or(0, Into::into),
        };
        // Blocked over the fork, so that the watcher handles none before it has set the handlers
        // that it keeps
        // SAFETY: masks of signals, which sigfillset and pthread_sigmask write in full
        let masks: [libc::sigset_t; 2] = unsafe {
            let mut masks: [libc::sigset_t; 2] = std::mem::zeroed();
            libc::sigfillset(&mut masks[0]);
            libc::pthread_sigmask(libc::SIG_SETMASK, &masks[0], &mut masks[1]);
            masks
        };
        // SAFETY: the child makes system calls alone, into memory allocated before or mapped since
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            watch(output.as_raw_fd(), descriptors, &mut table, &interval);
        }
        // SAFETY: the mask that this thread had
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &masks[1], std::ptr::null_mut()) };
        if pid == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pid,
            input: Some(raised(input)),
        })
    }

    /// Whether the watcher runs still. One that has ended is reaped
    fn is_running(&self) -> bool {
        let mut status = 0;
        // SAFETY: waits for nothing, and writes no more than the status it is given
        unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) == 0 }
    }
}

/// What the forked process does: waits for this process to let go of its end of the pipe, then
/// unmounts the filesystem, as `table` lists it. Never returns, so that nothing is dropped
fn watch(
    output: RawFd,
    descriptors: RawFd,
    table: &mut impl Table,
    interval: &libc::timespec,
) -> ! {
    // SAFETY: system calls, on what this process holds alone
    unsafe {
        let ends_job = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];
        let mut action: libc::sigaction = std::mem::zeroed();
        // Every signal on the systems this runs on, of which those that cannot be caught, and
        // those past what there are, are left as they are
        for signal in 1..65 {
            action.sa_sigaction = if ends_job.contains(&signal) {
                libc::SIG_IGN
            } else {
                libc::SIG_DFL
            };
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        libc::setsid();
        // Holding no directory busy, as one on a volume to be ejected
        libc::chdir(c"/".as_ptr());
        close_all_but(output, descriptors);
    }
    let mut byte = 0_u8;
    loop {
        // SAFETY: reads one byte into `byte`
        match unsafe { libc::read(output, (&raw mut byte).cast(), 1) } {
            0 => break,
            -1 if Errno::last() == Errno::EINTR => {}
            // Never written to: this process kills the watcher to dismiss it
            // SAFETY: ends this process alone
            _ => unsafe { libc::_exit(0) },
        }
    }
    loop {
        match table.listed() {
            // SAFETY: ends this process alone
            Some(Listed::Gone) => unsafe { libc::_exit(0) },
            Some(Listed::Last) => table.unmount(),
            Some(Listed::Covered) | None => {}
        }
        // SAFETY: reads no more than the time it is given
        unsafe { libc::nanosleep(interval, std::ptr::null_mut()) };
    }
}

/// Closes every descriptor below `descriptors` but `kept`, and on macOS every one that it lists
fn close_all_but(kept: RawFd, descriptors: RawFd) {
    #[cfg(target_os = "macos")]
    close_listed_but(kept);
    // In two calls where Linux can, as where tests run under limits of a billion descriptors
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if kept > 0 {
        // As the system call takes them, in full registers
        let close_range = |first: libc::c_long, last: libc::c_long| {
            let flags: libc::c_long = 0;
            // SAFETY: closes descriptors, which this process holds alone
            unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) == 0 }
        };
        let (kept, last) = (
            libc::c_long::from(kept),
            libc::c_long::from(libc::c_uint::MAX),
        );
        if close_range(0, kept - 1) && close_range(kept + 1, last) {
            return;
        }
    }
    for fd in (0..descriptors).filter(|&fd| fd != kept) {
        // SAFETY: as above
        unsafe { libc::close(fd) };
    }
}

/// Closes every descriptor that macOS lists for this process but `kept`, as one above the limit
/// on them, where it was lowered since the descriptor was opened
#[cfg(target_os = "macos")]
fn close_listed_but(kept: RawFd) {
    // SAFETY: no pointers
    let me = unsafe { libc::getpid() };
    let list = |buffer: *mut libc::c_void, size: libc::c_int| {
        // SAFETY: writes no more than the size it is given, and with no buffer, nothing
        unsafe { libc::proc_pidinfo(me, libc::PROC_PIDLISTFDS, 0, buffer, size) }
    };
    // Room for every descriptor, and more: none is opened meanwhile, in this process alone
    let size = list(std::ptr::null_mut(), 0);
    let Some(len) = usize::try_from(size).ok().filter(|&len| len > 0) else {
        return;
    };
    // SAFETY: maps new memory, which nothing else uses
    let buffer = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if buffer == libc::MAP_FAILED {
        return;
    }
    let listed = usize::try_from(list(buffer, size)).unwrap_or(0) / size_of::<libc::proc_fdinfo>();
    // SAFETY: as many as were written, into memory aligned to a page
    let fds = unsafe { std::slice::from_raw_parts(buffer.cast::<libc::proc_fdinfo>(), listed) };
    for fd in fds.iter().map(|info| info.proc_fd).filter(|&fd| fd != kept) {
        // SAFETY: closes descriptors, which this process holds alone
        unsafe { libc::close(fd) };
    }
    // SAFETY: mapped above, and not used after
    unsafe { libc::munmap(buffer, len) };
}

/// `fd`, moved to the highest descriptor free below the process's limit and `DESCRIPTORS`, so
/// that the kernel closes it before the files the process opens. Several, as of several mounts,
/// take those below each other. Left where it is where none above it is free
fn raised(fd: OwnedFd) -> OwnedFd {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes no more than the limits it is given
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return fd;
    }
    let top = RawFd::try_from(limit.rlim_cur).map_or(DESCRIPTORS, |top| top.min(DESCRIPTORS));
    for lowest in (fd.as_raw_fd() + 1..top).rev() {
        // The lowest free descriptor at or above `lowest`
        match fcntl(&fd, FcntlArg::F_DUPFD_CLOEXEC(lowest)) {
            Ok(raised) => {
                // SAFETY: a new descriptor, which nothing else owns
                let raised = unsafe { OwnedFd::from_raw_fd(raised) };
                if raised.as_raw_fd() < top {
                    return raised;
                }
            }
            // None free below the limit at or above `lowest`
            Err(Errno::EMFILE) => {}
            Err(_) => break,
        }
    }
    fd
}

impl Drop for ExitWatcher {
    /// Ends the watcher without its unmounting anything
    fn drop(&mut self) {
        // Unless it has ended: one that someone else reaped, as where this process ignores
        // SIGCHLD, may have had its pid given to another process since
        if !self.is_running() {
            return;
        }
        // Its input is kept open until it has ended, so that it never sees that end. Where it
        // cannot be killed, its input is closed instead, and it ends by itself once it finds
        // the filesystem gone
        // SAFETY: a signal, to a child of this process's that has not been reaped
        if unsafe { libc::kill(self.pid, libc::SIGKILL) } != 0 {
            self.input = None;
        }
        // Polled rather than waited for: where this process ignores SIGCHLD, the kernel reaps
        // the watcher itself, and macOS returns from a wait for it only once this process has
        // no child left
        let deadline = Instant::now() + KILL_WAIT;
        while self.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
mod test {
    use std::fs::File;
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::process::ExitStatus;
    use std::process::Stdio;
    use std::ptr::NonNull;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;

    use super::*;

    const SOURCE: &[u8] = b"</private/tmp/fuser-nfs.a1b2/socket>:/export";
    const MOUNTPOINT: &[u8] = b"/private/tmp/mount";
    /// Far longer than what is waited for takes
    const BOUND: Duration = Duration::from_secs(30);
    /// Set for a child process that runs a test here again, in a process of its own
    const CHILD: &str = "FUSER_TEST_EXIT_WATCHER_CHILD";

    #[test]
    fn the_filesystem_is_listed_last_while_its_mount_point_names_it() {
        let root: (&[u8], &[u8]) = (b"/", b"/dev/disk1s1");
        let ours = (MOUNTPOINT, SOURCE);
        let cover: (&[u8], &[u8]) = (MOUNTPOINT, b"/dev/disk2s1");
        let inside: (&[u8], &[u8]) = (b"/private/tmp/mount/inside", b"/dev/disk3s1");
        // A mount point that only starts as the filesystem's does, and another's source that
        // only starts as its source does
        let beside: (&[u8], &[u8]) = (b"/private/tmp/mount (2)", SOURCE);
        let longer: (&[u8], &[u8]) = (MOUNTPOINT, b"</private/tmp/fuser-nfs.a1b2/socket>:/exports");
        let of = |mounts: &[(&[u8], &[u8])]| listed(mounts.iter().copied(), SOURCE, MOUNTPOINT);
        assert_eq!(of(&[root, ours, inside]), Listed::Last);
        assert_eq!(of(&[root, ours, cover]), Listed::Covered);
        assert_eq!(of(&[root, ours, cover, inside, beside]), Listed::Covered);
        assert_eq!(of(&[root, ours, beside]), Listed::Last);
        assert_eq!(of(&[root, ours, longer]), Listed::Covered);
        assert_eq!(of(&[root, longer]), Listed::Gone);
        assert_eq!(of(&[root, beside, inside]), Listed::Gone);
        // Mounted again over another
        assert_eq!(of(&[root, cover, ours]), Listed::Last);
    }

    /// How many times the stand-in table was read, and asked to unmount, in memory that the
    /// watcher shares with this process
    #[derive(Debug, Default)]
    struct Asked {
        listings: AtomicU32,
        unmounts: AtomicU32,
    }

    /// An `Asked` in a mapping that a forked process shares
    struct Shared(NonNull<Asked>);

    impl Shared {
        fn new() -> Self {
            // SAFETY: a new anonymous mapping, of the size of an `Asked`, which mmap zeroes, as
            // `Asked::default` is
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size_of::<Asked>(),
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            assert_ne!(mapped, libc::MAP_FAILED);
            Self(NonNull::new(mapped.cast()).unwrap())
        }

        fn listings(&self) -> u32 {
            self.asked().listings.load(Ordering::SeqCst)
        }

        fn unmounts(&self) -> u32 {
            self.asked().unmounts.load(Ordering::SeqCst)
        }

        fn asked(&self) -> &Asked {
            // SAFETY: mapped until dropped
            unsafe { self.0.as_ref() }
        }
    }

    impl Drop for Shared {
        fn drop(&mut self) {
            // SAFETY: mapped by `new`, and not used after
            unsafe { libc::munmap(self.0.as_ptr().cast(), size_of::<Asked>()) };
        }
    }

    /// A table that lists the filesystem as `listings` say in turn, the last of them from then
    /// on, and notes what it was asked. Its last listing is to end the watcher, as one that a
    /// killed test leaves behind must
    struct StandIn {
        listings: &'static [Option<Listed>],
        asked: NonNull<Asked>,
    }

    impl Table for StandIn {
        fn listed(&mut self) -> Option<Listed> {
            // SAFETY: mapped for as long as the test that made this runs
            let asked = unsafe { self.asked.as_ref() };
            let n = asked.listings.fetch_add(1, Ordering::SeqCst) as usize;
            self.listings[n.min(self.listings.len() - 1)]
        }

        fn unmount(&mut self) {
            // SAFETY: as above
            let asked = unsafe { self.asked.as_ref() };
            asked.unmounts.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A watcher of a filesystem that `listings` list in turn, which notes what it is asked in
    /// `shared`
    fn watch(listings: &'static [Option<Listed>], shared: &Shared) -> ExitWatcher {
        let table = StandIn {
            listings,
            asked: shared.0,
        };
        ExitWatcher::spawn(table, Duration::from_millis(1)).unwrap()
    }

    /// Waits for `condition`, which should hold within `BOUND`
    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + BOUND;
        while !condition() {
            assert!(Instant::now() < deadline, "not within {BOUND:?}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// How the watcher ended, which it should within `BOUND`
    fn ended(watcher: &ExitWatcher) -> ExitStatus {
        let mut status = 0;
        until(|| {
            // SAFETY: waits for nothing, and writes no more than the status it is given
            let reaped = unsafe { libc::waitpid(watcher.pid, &mut status, libc::WNOHANG) };
            assert_ne!(reaped, -1, "{}", io::Error::last_os_error());
            reaped == watcher.pid
        });
        ExitStatus::from_raw(status)
    }

    /// How many times a watcher of a filesystem that `listings` list in turn reads the table once
    /// this process lets go of the pipe, and how many times it unmounts the filesystem
    fn watched(listings: &'static [Option<Listed>]) -> (u32, u32) {
        let shared = Shared::new();
        let mut watcher = watch(listings, &shared);
        drop(watcher.input.take());
        assert!(ended(&watcher).success());
        (shared.listings(), shared.unmounts())
    }

    #[test]
    fn the_filesystem_is_unmounted_once_this_process_lets_go_of_the_pipe() {
        let shared = Shared::new();
        let mut watcher = watch(&[Some(Listed::Last), Some(Listed::Gone)], &shared);
        // A session of its own, which leaves the group that Ctrl-C signals
        // SAFETY: asks of a process, and nothing more
        until(|| unsafe { libc::getsid(watcher.pid) } == watcher.pid);
        assert!(watcher.is_running());
        assert_eq!((shared.listings(), shared.unmounts()), (0, 0));
        // Ignoring the signals that end a job
        // SAFETY: a signal, to the watcher, which has not been reaped
        assert_eq!(unsafe { libc::kill(watcher.pid, libc::SIGTERM) }, 0);
        drop(watcher.input.take());
        assert!(ended(&watcher).success());
        assert_eq!((shared.listings(), shared.unmounts()), (2, 1));
    }

    #[test]
    fn a_filesystem_mounted_over_is_unmounted_once_uncovered() {
        const LISTINGS: &[Option<Listed>] = &[
            Some(Listed::Covered),
            Some(Listed::Covered),
            Some(Listed::Last),
            Some(Listed::Gone),
        ];
        assert_eq!(watched(LISTINGS), (4, 1));
    }

    #[test]
    fn a_filesystem_unmounted_already_is_left_alone() {
        assert_eq!(watched(&[Some(Listed::Gone)]), (1, 0));
    }

    #[test]
    fn a_table_that_cannot_be_read_is_read_again() {
        const LISTINGS: &[Option<Listed>] = &[None, None, Some(Listed::Last), Some(Listed::Gone)];
        assert_eq!(watched(LISTINGS), (4, 1));
    }

    #[test]
    fn a_filesystem_still_listed_once_unmounted_is_unmounted_again() {
        const LISTINGS: &[Option<Listed>] =
            &[Some(Listed::Last), Some(Listed::Last), Some(Listed::Gone)];
        assert_eq!(watched(LISTINGS), (3, 2));
    }

    #[test]
    fn the_watcher_holds_no_file_of_this_process() {
        let (read, write) = nix::unistd::pipe().unwrap();
        // Lest a program that another test starts meanwhile hold it too
        fcntl(&write, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        let shared = Shared::new();
        let _watcher = watch(&[Some(Listed::Gone)], &shared);
        // The pipe ends once this process lets go of its end, which the watcher closed too
        drop(write);
        nix::fcntl::fcntl(&read, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
        let mut read = File::from(read);
        // Not yet while it fails with EAGAIN
        until(|| matches!(read.read(&mut [0]), Ok(0)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_watcher_holds_no_file_above_a_limit_lowered_since_it_was_opened() {
        let limits = || {
            let mut limits = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: getrlimit writes no more than the limits it is given
            let got = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) };
            assert_eq!(got, 0);
            limits
        };
        let set = |rlim_cur: libc::rlim_t| {
            let limits = libc::rlimit {
                rlim_cur,
                ..limits()
            };
            // SAFETY: setrlimit reads no more than the limits it is given
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
        };
        let before = limits().rlim_cur;
        let high = 2 * DESCRIPTORS;
        let (read, write) = nix::unistd::pipe().unwrap();
        fcntl(&write, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        // Opened under a limit above it, which is lowered below it before the watcher forks, and
        // never below what it was, but where that is above `DESCRIPTORS`
        set(before.max(libc::rlim_t::try_from(high).unwrap() + 64));
        // SAFETY: a new descriptor, which nothing else owns
        let above = unsafe {
            OwnedFd::from_raw_fd(fcntl(&write, FcntlArg::F_DUPFD_CLOEXEC(high)).unwrap())
        };
        assert!(above.as_raw_fd() >= high);
        set(before.min(libc::rlim_t::try_from(DESCRIPTORS).unwrap()));
        let shared = Shared::new();
        let _watcher = watch(&[Some(Listed::Gone)], &shared);
        set(before);
        // The pipe ends once this process lets go of its ends, which the watcher closed too
        drop((write, above));
        nix::fcntl::fcntl(&read, FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK)).unwrap();
        let mut read = File::from(read);
        until(|| matches!(read.read(&mut [0]), Ok(0)));
    }

    #[test]
    fn the_pipe_is_kept_above_the_files_this_process_opens() {
        let shared = Shared::new();
        let open = || File::open("/dev/null").unwrap();
        let before: Vec<File> = (0..4).map(|_| open()).collect();
        // Of two mounts, as one process may have
        let listings = &[Some(Listed::Last), Some(Listed::Gone)];
        let other_shared = Shared::new();
        let [mut watcher, other] = [
            watch(listings, &shared),
            watch(&[Some(Listed::Gone)], &other_shared),
        ];
        let after: Vec<File> = (0..8).map(|_| open()).collect();
        for pipe in [&watcher, &other].map(|watcher| watcher.input.as_ref().unwrap().as_raw_fd()) {
            assert!(pipe < DESCRIPTORS);
            for file in before.iter().chain(&after).map(AsRawFd::as_raw_fd) {
                assert!(pipe > file, "{pipe} is below {file}");
            }
        }
        // And is still the end that the watcher waits for
        drop(watcher.input.take());
        assert!(ended(&watcher).success());
        assert_eq!(shared.unmounts(), 1);
    }

    #[test]
    fn a_dropped_watcher_unmounts_nothing_and_leaves_no_zombie() {
        let shared = Shared::new();
        let watcher = watch(&[Some(Listed::Last), Some(Listed::Gone)], &shared);
        let pid = watcher.pid;
        drop(watcher);
        let mut status = 0;
        // SAFETY: waits for nothing, and writes no more than the status it is given
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(Errno::last(), Errno::ECHILD);
        assert_eq!((shared.listings(), shared.unmounts()), (0, 0));
    }

    /// Runs the test named `test` here again, in a child process with `CHILD` set, which should
    /// pass it within `BOUND`
    fn rerun(test: &str) {
        // The test's path, but for the crate's name
        let module = module_path!().split_once("::").unwrap().1;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{test}"), "--test-threads=1"])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + BOUND;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{test} did not finish within {BOUND:?} in a child process");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut out = String::new();
        let mut stdout = child.stdout.take().unwrap();
        stdout.read_to_string(&mut out).unwrap();
        assert!(
            status.success() && out.contains(" 1 passed"),
            "{status}: {out}"
        );
    }

    /// Where this process ignores SIGCHLD, macOS returns from a wait for one child only once
    /// none is left: dropping a watcher waits for it no longer than it takes to end all the same,
    /// while another child lives on
    #[test]
    fn a_watcher_is_dropped_at_once_where_this_process_ignores_sigchld() {
        if std::env::var_os(CHILD).is_none() {
            rerun("a_watcher_is_dropped_at_once_where_this_process_ignores_sigchld");
            return;
        }
        // SAFETY: nothing in this process, which runs this test alone, handles SIGCHLD
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let shared = Shared::new();
        let [watcher, other] = [(); 2].map(|()| watch(&[Some(Listed::Gone)], &shared));
        drop(watcher);
        drop(other);
    }

    /// The kernel's table lists the root filesystem last on `/`, and the filesystem of a source
    /// that nothing mounts nowhere
    #[cfg(fuser_mount_impl = "nfs")]
    #[test]
    fn the_kernel_table_lists_what_is_mounted() {
        let mounts = crate::mnt::mount_table::mounts().unwrap();
        let root = crate::mnt::mount_table::Mounted::on(&mounts, c"/").unwrap();
        let root_source = root.from.to_str().unwrap();
        let mut table = KernelTable::new(root_source, c"/").unwrap();
        assert_eq!(table.listed(), Some(Listed::Last));
        // And so it does with no room for them all at first, for which more is made
        table.room = Room::of(1).unwrap();
        assert_eq!(table.listed(), Some(Listed::Last));
        assert!(table.room.len > 1);
        let mut table = KernelTable::new(std::str::from_utf8(SOURCE).unwrap(), c"/").unwrap();
        assert_eq!(table.listed(), Some(Listed::Gone));
    }
}
