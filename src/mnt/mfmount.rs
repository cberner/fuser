//! macFUSE's FSKit backend, reached through its MFMount framework.
//!
//! FSKit volumes have no FUSE device fd: macFUSE delivers the same FUSE messages over an
//! `MFChannelRef` instead, so a session using this backend receives and sends through the
//! channel rather than read(2)/writev(2). The framework is loaded at runtime, so that fuser
//! still loads with macFUSE releases that do not ship it.

use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::c_char;
use std::ffi::c_void;
use std::io;
use std::io::IoSlice;
use std::path::Path;
use std::path::PathBuf;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use std::time::Instant;

use nix::errno::Errno;

use crate::mnt::Unmount;
use crate::mnt::mount_table;
use crate::mnt::mount_table::MacOs;
use crate::mnt::mount_table::Mounted;
use crate::mnt::mount_table::System;
use crate::mnt::mount_table::Unmounted;

const FRAMEWORK_PATH: &CStr =
    c"/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount";

/// The mount option that selects macFUSE's FSKit backend, which fuser always mounts with
pub(crate) const FSKIT_BACKEND_OPTION: &str = "backend=fskit";

/// How long MFMount() is given to return once the channel has ended, which it does at once
/// when its own failure is what ended it
const ENDED_WAIT: Duration = Duration::from_secs(5);

type MFTypeRef = *mut c_void;

type ReleaseFn = unsafe extern "C" fn(MFTypeRef);
type GetBodyBuffersFn = unsafe extern "C" fn(MFTypeRef, *mut *const libc::iovec) -> isize;
type ChannelCreateFn = unsafe extern "C" fn() -> MFTypeRef;
type InterruptFn = unsafe extern "C" fn(MFTypeRef) -> bool;
type WaitForNextMessageFn = unsafe extern "C" fn(MFTypeRef, i32) -> i32;
type CopyNextMessageFn = unsafe extern "C" fn(MFTypeRef) -> MFTypeRef;
type SendMessageFn = unsafe extern "C" fn(MFTypeRef, *const libc::iovec, usize) -> isize;
type ChannelCloseFn = unsafe extern "C" fn(MFTypeRef) -> bool;
type MountFn = unsafe extern "C" fn(MFTypeRef, *const c_char, *const c_char, bool) -> i32;

struct Api {
    release: ReleaseFn,
    message_get_body_buffers: GetBodyBuffersFn,
    channel_create: ChannelCreateFn,
    channel_interrupt: InterruptFn,
    channel_wait_for_next_message: WaitForNextMessageFn,
    channel_copy_next_message: CopyNextMessageFn,
    channel_send_message: SendMessageFn,
    channel_close: ChannelCloseFn,
    mount: MountFn,
}

fn api() -> io::Result<&'static Api> {
    static API: OnceLock<Result<Api, String>> = OnceLock::new();
    API.get_or_init(load)
        .as_ref()
        .map_err(|message| io::Error::new(io::ErrorKind::Unsupported, message.clone()))
}

fn load() -> Result<Api, String> {
    // SAFETY: the path is NUL-terminated, and the handle is never closed, so that the
    // resolved function pointers stay valid for the life of the process
    let handle =
        unsafe { libc::dlopen(FRAMEWORK_PATH.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!(
            "{FRAMEWORK_PATH:?} could not be loaded ({}); \
             the FSKit backend needs macFUSE 5.3.3 or later",
            dl_error()
        ));
    }
    macro_rules! symbol {
        ($name:literal, $ty:ty) => {{
            let name = CString::new($name).unwrap();
            // SAFETY: handle is a valid dlopen handle and name is NUL-terminated
            let sym = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if sym.is_null() {
                return Err(format!("MFMount has no symbol {}: {}", $name, dl_error()));
            }
            // SAFETY: the signature matches the declaration in MFMount.h
            unsafe { std::mem::transmute::<*mut c_void, $ty>(sym) }
        }};
    }
    Ok(Api {
        release: symbol!("MFRelease", ReleaseFn),
        message_get_body_buffers: symbol!("MFMessageGetBodyBuffers", GetBodyBuffersFn),
        channel_create: symbol!("MFChannelCreate", ChannelCreateFn),
        channel_interrupt: symbol!("MFChannelInterrupt", InterruptFn),
        channel_wait_for_next_message: symbol!("MFChannelWaitForNextMessage", WaitForNextMessageFn),
        channel_copy_next_message: symbol!("MFChannelCopyNextMessage", CopyNextMessageFn),
        channel_send_message: symbol!("MFChannelSendMessage", SendMessageFn),
        channel_close: symbol!("MFChannelClose", ChannelCloseFn),
        mount: symbol!("MFMount", MountFn),
    })
}

fn dl_error() -> String {
    // SAFETY: dlerror returns NULL or a NUL-terminated string
    let err = unsafe { libc::dlerror() };
    if err.is_null() {
        "unknown error".to_owned()
    } else {
        unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned()
    }
}

/// A reference to a channel, shared by the session and its pending mount. The channel is
/// closed once, by whichever of them first asks, and released once both are done with it
#[derive(Debug)]
struct ChannelRef {
    channel: NonNull<c_void>,
    closed: AtomicBool,
}

// SAFETY: MFMount channels may be used from several threads at once (MFMount.h)
unsafe impl Send for ChannelRef {}
unsafe impl Sync for ChannelRef {}

impl ChannelRef {
    fn as_ptr(&self) -> MFTypeRef {
        self.channel.as_ptr()
    }

    /// Ends the connection: a session waiting for a message wakes with an error
    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(api) = api() {
            // SAFETY: the channel is valid, and closed only here
            unsafe { (api.channel_close)(self.as_ptr()) };
        }
    }

    /// Whether this process closed the channel: its session has ended, or was never to run
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for ChannelRef {
    fn drop(&mut self) {
        if let Ok(api) = api() {
            // SAFETY: the channel is valid, and released only here
            unsafe { (api.release)(self.as_ptr()) };
        }
    }
}

/// A mounted volume's channel. It must outlive the mount, and is closed on drop.
#[derive(Debug)]
pub(crate) struct MfChannel {
    channel: Arc<ChannelRef>,
}

impl MfChannel {
    /// Mount a volume at `mountpoint` using the FSKit backend.
    ///
    /// MFMount() does not return until the volume has answered its first requests, so it
    /// runs on a thread of its own. This returns once the first request has arrived, or with
    /// the error if the mount failed before then; `PendingMount::wait` waits for the rest.
    pub(crate) fn mount(mountpoint: &CStr, options: &str) -> io::Result<(MfChannel, PendingMount)> {
        let api = api()?;
        let options = CString::new(options)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount options"))?;
        // SAFETY: MFChannelCreate has no preconditions
        let channel = NonNull::new(unsafe { (api.channel_create)() })
            .ok_or_else(|| io::Error::other("MFChannelCreate() failed"))?;
        let channel = MfChannel {
            channel: Arc::new(ChannelRef {
                channel,
                closed: AtomicBool::new(false),
            }),
        };

        // The mount thread holds its own reference, as the session may end before MFMount()
        // returns
        let mounting = Arc::clone(&channel.channel);
        let mountpoint = mountpoint.to_owned();
        let progress = Arc::new(parking_lot::Mutex::new(Progress::Mounting));
        let returned = Arc::clone(&progress);
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("fuser-mfmount".to_owned())
            .spawn(move || {
                log::debug!("MFMount({mountpoint:?}, {options:?})");
                let before = MacOs.mounts().unwrap_or_default();
                // quiet: report failures through the result rather than dialogs
                // SAFETY: all pointers are valid for the duration of the call
                let result = unsafe {
                    (api.mount)(
                        mounting.as_ptr(),
                        mountpoint.as_ptr(),
                        options.as_ptr(),
                        true,
                    )
                };
                let result = mount_result(result);
                match &result {
                    Ok(()) => log::debug!("MFMount() succeeded"),
                    Err(err) => log::error!("{err}"),
                }
                let failed = result.is_err();
                mount_returned(&MacOs, &returned, &mountpoint, &before, !failed);
                // Sent before anyone is woken, so that whoever wakes finds the reason
                let _ = tx.send(result);
                if failed {
                    // Wake the wait below, or a session waiting for requests
                    // SAFETY: the channel is valid
                    unsafe { (api.channel_interrupt)(mounting.as_ptr()) };
                }
            })?;

        loop {
            match rx.try_recv() {
                Ok(result) => {
                    return result.map(|()| {
                        let pending = PendingMount::new(&channel, None, progress);
                        (channel, pending)
                    });
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(io::Error::other("MFMount() thread exited"));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            // SAFETY: the channel is valid
            let ready =
                unsafe { (api.channel_wait_for_next_message)(channel.channel.as_ptr(), 100) };
            if ready > 0 {
                let pending = PendingMount::new(&channel, Some(rx), progress);
                return Ok((channel, pending));
            }
            if ready < 0 && Errno::last() != Errno::EINTR {
                let ended = io::Error::last_os_error();
                // An MFMount() that fails closes the channel, which is what ends this wait,
                // before it returns with the reason: that is what to report
                return Err(match rx.recv_timeout(ENDED_WAIT) {
                    Ok(Err(reason)) => reason,
                    _ => ended,
                });
            }
        }
    }

    /// Ends the connection, which tells macFUSE that nothing serves the volume any more:
    /// what is asked of it then fails, rather than wait for an answer
    pub(crate) fn close(&self) {
        self.channel.close();
    }

    /// Waits for the session to end, which closes the channel, as it does once macFUSE has
    /// closed its end for a volume that was unmounted. A session that has not ended after
    /// `timeout` is ended by closing the channel here
    pub(crate) fn end_within(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !self.channel.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.channel.close();
    }

    /// Receive one message into `buffer`, as read(2) does on a FUSE device
    pub(crate) fn receive(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        let api = api().map_err(|_| Errno::ENODEV)?;
        // SAFETY: the channel is valid; the message is released below
        let message = unsafe { (api.channel_copy_next_message)(self.channel.as_ptr()) };
        if message.is_null() {
            return Err(Errno::last());
        }
        let mut iovecs: *const libc::iovec = std::ptr::null();
        // SAFETY: message is valid; the buffers are borrowed from it until it is released
        let count = unsafe { (api.message_get_body_buffers)(message, &mut iovecs) };
        let result = if count <= 0 {
            Err(Errno::last())
        } else {
            // SAFETY: MFMessageGetBodyBuffers returned count valid entries
            let iovecs = unsafe { std::slice::from_raw_parts(iovecs, count as usize) };
            let mut size = 0;
            let mut result = Ok(());
            for iov in iovecs {
                let Some(dest) = buffer.get_mut(size..size + iov.iov_len) else {
                    result = Err(Errno::EMSGSIZE);
                    break;
                };
                // SAFETY: the body buffer holds iov_len readable bytes
                dest.copy_from_slice(unsafe {
                    std::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
                });
                size += iov.iov_len;
            }
            result.map(|()| size)
        };
        // SAFETY: message was returned by a Copy function and is released once
        unsafe { (api.release)(message) };
        result
    }

    /// Send one message, as writev(2) does on a FUSE device
    pub(crate) fn send(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let api = api()?;
        // SAFETY: IoSlice is ABI compatible with iovec, and the channel is valid
        let rc = unsafe {
            (api.channel_send_message)(
                self.channel.as_ptr(),
                bufs.as_ptr().cast::<libc::iovec>(),
                bufs.len(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc as usize)
    }
}

/// How far a mount has come, which its thread and whoever unmounts settle between them
#[derive(Debug, PartialEq, Eq)]
enum Progress {
    /// MFMount() has not returned
    Mounting,
    /// Given up before MFMount() returned. A volume that it mounts all the same is unmounted
    /// by its thread: nothing is going to serve it
    Cancelled,
    /// MFMount() mounted the volume: which one, if the mount table listed it
    Mounted(Option<Mounted>),
    /// MFMount() failed, or the volume is no longer this session's to unmount
    Ended,
}

/// Settles what MFMount() made of the mount, once it has returned. `before` is what was
/// mounted when it was called
fn mount_returned(
    system: &impl System,
    progress: &parking_lot::Mutex<Progress>,
    mountpoint: &CStr,
    before: &[Mounted],
    mounted: bool,
) {
    let mut progress = progress.lock();
    if !mounted {
        *progress = Progress::Ended;
        return;
    }
    // Asked at once: the path names this volume now, and may name another later
    let mounts = system.mounts().unwrap_or_default();
    let volume = Mounted::on(&mounts, mountpoint);
    if volume.is_none() {
        log::debug!("The mount table lists nothing on {mountpoint:?}");
    }
    // What was mounted there before is what the path names again once the volume has gone:
    // unmounted by someone else already, and not this session's to unmount
    if volume.is_some_and(|volume| before.contains(volume)) {
        log::warn!(
            "{mountpoint:?} names what was mounted there before: the volume was unmounted \
             before MFMount() returned"
        );
        *progress = Progress::Ended;
        return;
    }
    let volume = volume.cloned();
    if *progress != Progress::Cancelled {
        *progress = Progress::Mounted(volume);
        return;
    }
    // For good, as nothing is going to serve the volume
    let is_it = volume
        .as_ref()
        .map(|volume| move |mounted: &Mounted| mounted == volume);
    if let Err(err) = mount_table::unmount_filesystem(system, mountpoint, is_it, Unmount::Final) {
        log::warn!("Unmounting {mountpoint:?}, which nothing serves: {err}");
    }
    *progress = Progress::Ended;
}

/// Unmounts a session's volume, or gives up its mount if that has not completed.
///
/// Returns whether the session is left for the caller to end: macFUSE ends it when it
/// unmounts the volume, which it does not do where there is none, or none that is this
/// session's
fn end_mount(
    system: &impl System,
    progress: &parking_lot::Mutex<Progress>,
    mountpoint: &CStr,
    how: Unmount,
) -> io::Result<bool> {
    let mut progress = progress.lock();
    let unmounted = match &*progress {
        // unmount(2) finds nothing mounted yet. The mount fails once the session has ended
        Progress::Mounting => {
            *progress = Progress::Cancelled;
            return Ok(true);
        }
        Progress::Cancelled | Progress::Ended => return Ok(true),
        Progress::Mounted(volume) => {
            // The volume as the mount table listed it, if it did
            let is_it = volume
                .as_ref()
                .map(|volume| move |mounted: &Mounted| mounted == volume);
            mount_table::unmount_filesystem(system, mountpoint, is_it, how)?
        }
    };
    *progress = Progress::Ended;
    Ok(unmounted == Unmounted::Before)
}

/// MFMount()'s result, which comes once the session has answered the volume's first requests
#[derive(Debug)]
pub(crate) struct PendingMount {
    /// None once MFMount() has returned
    result: parking_lot::Mutex<Option<mpsc::Receiver<io::Result<()>>>>,
    channel: Arc<ChannelRef>,
    progress: Arc<parking_lot::Mutex<Progress>>,
}

impl PendingMount {
    fn new(
        channel: &MfChannel,
        result: Option<mpsc::Receiver<io::Result<()>>>,
        progress: Arc<parking_lot::Mutex<Progress>>,
    ) -> Self {
        PendingMount {
            result: parking_lot::Mutex::new(result),
            channel: Arc::clone(&channel.channel),
            progress,
        }
    }

    /// Unmounts the volume from `mountpoint`, if that still names it: one that someone else
    /// unmounted is left alone, with whatever was mounted in its place. A mount that has not
    /// completed is given up instead. Either way the session ends
    pub(crate) fn unmount(&self, mountpoint: &CStr, how: Unmount) -> io::Result<()> {
        if end_mount(&MacOs, &self.progress, mountpoint, how)? {
            self.channel.close();
            // A mount that was given up is undone by its thread, should it complete all the
            // same: before this returns, as the process may exit next
            given_up(&self.result, ENDED_WAIT);
        }
        Ok(())
    }

    /// Waits, for at most `timeout`, for MFMount() to return: the volume is then reachable at
    /// the mount point, or failed to mount. The session must be running meanwhile: once it
    /// has ended the mount can only fail, and is given no longer than `ENDED_WAIT` to. Once
    /// MFMount() has returned, this returns `Ok` at once
    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<()> {
        let mut receiver = self.result.lock();
        let Some(pending) = receiver.as_ref() else {
            return Ok(());
        };
        let ended = || self.channel.is_closed();
        let result = await_result(pending, ended, timeout, ENDED_WAIT)?;
        *receiver = None;
        result
    }
}

/// Waits for the MFMount() of a session that has ended to return: its thread sends the
/// result once it has settled what became of the mount. For no longer than `wait`
fn given_up(result: &parking_lot::Mutex<Option<mpsc::Receiver<io::Result<()>>>>, wait: Duration) {
    let mut receiver = result.lock();
    let Some(pending) = receiver.as_ref() else {
        return;
    };
    match pending.recv_timeout(wait) {
        // Whatever it returned: nobody is left to tell
        Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => *receiver = None,
        Err(mpsc::RecvTimeoutError::Timeout) => log::warn!(
            "MFMount() has not returned: what it mounts yet is unmounted once it does, if \
             this process is still there"
        ),
    }
}

/// Waits for what MFMount() returns, which its thread sends to `pending`: for `timeout`, and
/// once `ended` says that the session has ended for no more than another `ended_wait`. An
/// error, rather than a result, if it has not returned by then
fn await_result(
    pending: &mpsc::Receiver<io::Result<()>>,
    ended: impl Fn() -> bool,
    timeout: Duration,
    ended_wait: Duration,
) -> io::Result<io::Result<()>> {
    const POLL: Duration = Duration::from_millis(50);
    let mut deadline = Instant::now() + timeout;
    let mut has_ended = false;
    loop {
        if !has_ended && ended() {
            has_ended = true;
            deadline = deadline.min(Instant::now() + ended_wait);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match pending.recv_timeout(left.min(POLL)) {
            Ok(result) => return Ok(result),
            Err(mpsc::RecvTimeoutError::Timeout) if !left.is_zero() => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let message = if has_ended {
                    "the session ended before MFMount() returned"
                } else {
                    "MFMount() did not return"
                };
                return Err(io::Error::new(io::ErrorKind::TimedOut, message));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Ok(Err(io::Error::other("MFMount() thread exited")));
            }
        }
    }
}

fn mount_result(result: i32) -> io::Result<()> {
    let message = match result {
        0 => return Ok(()),
        1 => "this version of macOS is not supported by macFUSE's FSKit backend",
        2 => "macFUSE's helper tools could not be installed",
        3 => "macFUSE's file system extension could not be found",
        4 => {
            "macFUSE's file system extension needs to be enabled in System Settings > \
             General > Login Items & Extensions > File System Extensions"
        }
        5 => "the mount point could not be created",
        _ => {
            let err = io::Error::last_os_error();
            // What MFMount() sets for every failure it has no result for, such as a mount
            // point or an option that mount(8) refuses. It names the failure itself
            if err.raw_os_error() == Some(libc::EAGAIN) {
                return Err(io::Error::other(
                    "MFMount() failed: macFUSE reports the reason on standard error and in \
                     the system log",
                ));
            }
            return Err(io::Error::new(
                err.kind(),
                format!("MFMount() failed: {err}"),
            ));
        }
    };
    Err(io::Error::other(format!("MFMount() failed: {message}")))
}

impl Drop for MfChannel {
    fn drop(&mut self) {
        self.close();
    }
}

/// The mount point as the mount table names what is mounted on it: absolute, and without
/// symbolic links. MFMount() hands the path to a service of macFUSE's, to which a relative one
/// means another place, and the volume is later unmounted by it, wherever the process has
/// gone since.
///
/// A mount point that does not exist is macFUSE's to create, as one in `/Volumes` may be: the
/// directory it is to be in is resolved instead
pub(crate) fn real_mountpoint(mountpoint: &Path) -> io::Result<PathBuf> {
    let named = |err| crate::mnt::context(format_args!("mountpoint {}", mountpoint.display()), err);
    let missing = match std::fs::canonicalize(mountpoint) {
        Ok(real) => return Ok(real),
        Err(err) if err.kind() == io::ErrorKind::NotFound => err,
        Err(err) => return Err(named(err)),
    };
    let (Some(parent), Some(name)) = (mountpoint.parent(), mountpoint.file_name()) else {
        return Err(named(missing));
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok(std::fs::canonicalize(parent).map_err(named)?.join(name))
}

/// Which of the users that a session was asked to answer it tells apart itself.
///
/// macFUSE's FSKit backend says who makes a request on macOS 27 or later only: before that,
/// every request reads as root's. A session that answered only its owner would refuse them
/// all, so it filters nothing: whether other users reach its volume is up to macFUSE, which
/// is told nothing of allow_other for such a session. One that answers root and its owner
/// is mounted with allow_other, and is all that keeps other users out: of those it can tell
/// from root
pub(crate) fn filtered_acl(acl: crate::SessionACL) -> crate::SessionACL {
    use crate::SessionACL;

    match acl {
        SessionACL::Owner => {
            log::warn!(
                "macFUSE's FSKit backend does not say who makes a request before macOS 27, so \
                 fuser does not enforce SessionACL::Owner: keeping other users out is left to \
                 macFUSE"
            );
            SessionACL::All
        }
        SessionACL::RootAndOwner => {
            log::warn!(
                "SessionACL::RootAndOwner keeps other users out only where macFUSE's FSKit \
                 backend says who makes a request: on macOS 27 or later, with macFUSE 5.4.0 \
                 or later"
            );
            SessionACL::RootAndOwner
        }
        SessionACL::All => SessionACL::All,
    }
}

/// The mount options for MFMount(): `options` and the session's ACL, selecting the FSKit
/// backend. A backend other than FSKit is refused: macFUSE's kernel extension is not supported.
///
/// Left out is what macFUSE has no option for, which its own libfuse does not pass on either:
/// auto_unmount is the work of Linux's mount helper, and subtype and dirsync are Linux's
pub(crate) fn fskit_options(
    options: &[crate::MountOption],
    acl: crate::SessionACL,
) -> io::Result<String> {
    use crate::MountOption;

    let passed_on = |option: &&MountOption| match option {
        MountOption::AutoUnmount => {
            log::warn!(
                "MountOption::AutoUnmount is ignored: macFUSE has no auto_unmount, so the \
                 mount stays if this process exits without unmounting"
            );
            false
        }
        MountOption::DirSync => {
            log::warn!("MountOption::DirSync is ignored: macOS has no such mount option");
            false
        }
        MountOption::Subtype(_) => false,
        _ => true,
    };
    let options: Vec<MountOption> = options.iter().filter(passed_on).cloned().collect();
    let mut args = crate::mnt::fuse_args_options(&options, acl);
    if let Some(other) = args
        .iter()
        .find(|arg| arg.starts_with("backend=") && *arg != FSKIT_BACKEND_OPTION)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{other}: fuser only supports macFUSE's FSKit backend"),
        ));
    }
    if !args.iter().any(|arg| arg == FSKIT_BACKEND_OPTION) {
        args.push(FSKIT_BACKEND_OPTION.to_owned());
    }
    Ok(args.join(","))
}

#[cfg(test)]
mod test {
    use std::ffi::CStr;
    use std::io;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;

    use nix::errno::Errno;
    use parking_lot::Mutex;

    use super::Progress;
    use super::await_result;
    use super::end_mount;
    use super::filtered_acl;
    use super::fskit_options;
    use super::given_up;
    use super::mount_result;
    use super::mount_returned;
    use super::real_mountpoint;
    use crate::MountOption;
    use crate::SessionACL;
    use crate::mnt::Unmount;
    use crate::mnt::mount_table::Mounted;
    use crate::mnt::mount_table::System;
    use crate::mnt::mount_table::fake::Mounts;
    use crate::mnt::mount_table::fake::volume;

    const MOUNTPOINT: &CStr = c"/mnt";

    fn mounted_as(volume: &Mounted) -> Mutex<Progress> {
        Mutex::new(Progress::Mounted(Some(volume.clone())))
    }

    /// macFUSE ends the session of a volume that is unmounted. A session whose volume was
    /// not, by this unmount, is left for the caller to end
    #[test]
    fn a_session_ends_with_the_unmount_of_its_volume() {
        let (root, ours) = (volume(1, c"/"), volume(2, MOUNTPOINT));
        let system = Mounts::of(&[&root, &ours]);
        let progress = mounted_as(&ours);
        assert!(!end_mount(&system, &progress, MOUNTPOINT, Unmount::Orderly).unwrap());
        assert_eq!(system.unmounts(), [(MOUNTPOINT.to_owned(), false)]);
        assert_eq!(system.fsids(), [1]);
        // Nothing is left to unmount after that
        assert!(end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap());
        assert_eq!(system.unmounts().len(), 1);
    }

    /// Unmounted by someone else, as with umount(8), who may have mounted another filesystem
    /// on the same path since: that one is not this session's to unmount
    #[test]
    fn what_was_mounted_since_is_left_alone() {
        let (root, ours, other) = (
            volume(1, c"/"),
            volume(2, MOUNTPOINT),
            volume(3, MOUNTPOINT),
        );
        for mounted_now in [&[&root, &other][..], &[&root]] {
            let system = Mounts::of(mounted_now);
            let progress = mounted_as(&ours);
            assert!(end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap());
            assert_eq!(system.unmounts(), []);
            assert_eq!(*progress.lock(), Progress::Ended);
        }
        // Mounted over this session's volume, the other is what the path names
        let system = Mounts::of(&[&root, &ours, &other]);
        let progress = mounted_as(&ours);
        let err = end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(system.unmounts(), []);
        // Once that one is gone, the volume can be unmounted
        system.unmount(MOUNTPOINT, false).unwrap();
        assert!(!end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap());
        assert_eq!(system.fsids(), [1]);
    }

    #[test]
    fn a_volume_in_use_stays_mounted_and_can_be_unmounted_later() {
        let ours = volume(2, MOUNTPOINT);
        let system = Mounts::of(&[&ours]);
        system.in_use.set(true);
        let progress = mounted_as(&ours);
        let err = end_mount(&system, &progress, MOUNTPOINT, Unmount::Orderly).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(system.fsids(), [2]);
        system.in_use.set(false);
        assert!(!end_mount(&system, &progress, MOUNTPOINT, Unmount::Orderly).unwrap());
        assert_eq!(system.fsids(), []);
    }

    /// Nothing is left to unmount a volume with once its mount is given up, as when the
    /// session is dropped
    #[test]
    fn a_volume_in_use_is_unmounted_by_force_when_its_mount_is_given_up() {
        let ours = volume(2, MOUNTPOINT);
        let system = Mounts::of(&[&ours]);
        system.in_use.set(true);
        let progress = mounted_as(&ours);
        assert!(!end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap());
        assert_eq!(
            system.unmounts(),
            [
                (MOUNTPOINT.to_owned(), false),
                (MOUNTPOINT.to_owned(), true)
            ]
        );
        assert_eq!(system.fsids(), []);
        assert_eq!(*progress.lock(), Progress::Ended);
    }

    /// Without a mount table to go by, the mount point is unmounted as it was before one
    /// was asked
    #[test]
    fn a_volume_that_the_mount_table_does_not_tell_of_is_taken_to_be_mounted() {
        let ours = volume(2, MOUNTPOINT);
        // Not listed when it was mounted
        let system = Mounts::of(&[&ours]);
        let progress = Mutex::new(Progress::Mounting);
        system.listed.set(false);
        mount_returned(&system, &progress, MOUNTPOINT, &[], true);
        assert_eq!(*progress.lock(), Progress::Mounted(None));
        system.listed.set(true);
        assert!(!end_mount(&system, &progress, MOUNTPOINT, Unmount::Orderly).unwrap());
        assert_eq!(system.fsids(), []);

        // Not listed when it is unmounted, and gone by then
        let system = Mounts::of(&[]);
        system.listed.set(false);
        let progress = mounted_as(&ours);
        assert!(end_mount(&system, &progress, MOUNTPOINT, Unmount::Orderly).unwrap());
        assert_eq!(system.unmounts(), [(MOUNTPOINT.to_owned(), false)]);
    }

    #[test]
    fn a_mount_is_told_by_what_its_mount_point_names_once_mounted() {
        let (beneath, ours) = (volume(2, MOUNTPOINT), volume(3, MOUNTPOINT));
        let before = [beneath.clone()];
        let system = Mounts::of(&[&beneath, &ours]);
        let progress = Mutex::new(Progress::Mounting);
        mount_returned(&system, &progress, MOUNTPOINT, &before, true);
        assert_eq!(*progress.lock(), Progress::Mounted(Some(ours)));

        let progress = Mutex::new(Progress::Mounting);
        mount_returned(&system, &progress, MOUNTPOINT, &before, false);
        assert_eq!(*progress.lock(), Progress::Ended);
        assert_eq!(system.unmounts(), []);
    }

    /// A volume that someone else unmounted before MFMount() returned leaves its path to
    /// what was mounted there before it, which is not this session's to unmount
    #[test]
    fn what_was_mounted_before_is_not_taken_for_the_volume() {
        let beneath = volume(2, MOUNTPOINT);
        let before = [beneath.clone()];
        for progress in [Progress::Mounting, Progress::Cancelled] {
            let system = Mounts::of(&[&beneath]);
            system.in_use.set(true);
            let progress = Mutex::new(progress);
            mount_returned(&system, &progress, MOUNTPOINT, &before, true);
            assert_eq!(*progress.lock(), Progress::Ended);
            assert!(end_mount(&system, &progress, MOUNTPOINT, Unmount::Final).unwrap());
            assert_eq!(system.unmounts(), []);
            assert_eq!(system.fsids(), [2]);
        }
    }

    /// Given up before MFMount() returned, as when the session is dropped without having run:
    /// there is nothing for unmount(2) to find yet, least of all what the path names instead
    #[test]
    fn a_mount_given_up_before_it_completes_is_not_left_mounted() {
        let (beneath, ours) = (volume(2, MOUNTPOINT), volume(3, MOUNTPOINT));
        let before = [beneath.clone()];
        for how in [Unmount::Orderly, Unmount::Final] {
            let system = Mounts::of(&[&beneath]);
            let progress = Mutex::new(Progress::Mounting);
            assert!(end_mount(&system, &progress, MOUNTPOINT, how).unwrap());
            assert_eq!(system.unmounts(), []);
            // The mount fails for want of its session
            mount_returned(&system, &progress, MOUNTPOINT, &before, false);
            assert_eq!(system.unmounts(), []);
            assert_eq!(*progress.lock(), Progress::Ended);

            // Or completes all the same: nothing serves the volume, which is in use all the
            // same, by whoever looks at a new volume
            let progress = Mutex::new(Progress::Mounting);
            assert!(end_mount(&system, &progress, MOUNTPOINT, how).unwrap());
            system.mounted.borrow_mut().push(ours.clone());
            system.in_use.set(true);
            mount_returned(&system, &progress, MOUNTPOINT, &before, true);
            assert_eq!(
                system.unmounts(),
                [
                    (MOUNTPOINT.to_owned(), false),
                    (MOUNTPOINT.to_owned(), true)
                ]
            );
            assert_eq!(system.fsids(), [2]);
            assert_eq!(*progress.lock(), Progress::Ended);
        }
    }

    /// Whoever gives up a mount may exit next: its thread is given a moment to undo it first
    #[test]
    fn a_mount_that_was_given_up_is_waited_for() {
        let (sender, pending) = mpsc::channel();
        let result = Mutex::new(Some(pending));
        let begun = Instant::now();
        let returning = std::thread::spawn(move || {
            std::thread::sleep(SHORT);
            sender.send(Err(io::Error::other("failed"))).unwrap();
        });
        given_up(&result, LONG);
        assert!(begun.elapsed() >= SHORT && begun.elapsed() < LONG);
        assert!(result.lock().is_none());
        returning.join().unwrap();
        // It has returned, and is not waited for again
        given_up(&result, LONG);
        assert!(begun.elapsed() < LONG);

        // One that does not return is not waited for without end
        let (_sender, pending) = mpsc::channel();
        let result = Mutex::new(Some(pending));
        given_up(&result, SHORT);
        assert!(result.lock().is_some());
    }

    /// Longer than a wait that is to end early may take, and than one that is to time out is
    /// given
    const LONG: Duration = Duration::from_secs(60);
    const SHORT: Duration = Duration::from_millis(100);

    #[test]
    fn a_mount_that_has_returned_is_not_waited_for() {
        let (sender, pending) = mpsc::channel();
        sender.send(Err(io::Error::other("failed"))).unwrap();
        let begun = Instant::now();
        let result = await_result(&pending, || false, LONG, LONG).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "failed");
        assert!(begun.elapsed() < LONG);
    }

    #[test]
    fn a_mount_is_waited_for_while_the_session_runs() {
        let (_sender, pending) = mpsc::channel();
        let err = await_result(&pending, || false, SHORT, LONG).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "MFMount() did not return");
    }

    /// The session's end is what a mount that fails brings about, just before it says why
    #[test]
    fn a_mount_is_not_waited_for_long_once_the_session_has_ended() {
        let (sender, pending) = mpsc::channel();
        let begun = Instant::now();
        let err = await_result(&pending, || true, LONG, SHORT).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            err.to_string(),
            "the session ended before MFMount() returned"
        );
        assert!(begun.elapsed() < LONG);

        // The session ends while the mount is waited for, and the mount then fails
        let ended_at = Instant::now() + SHORT;
        let failing = std::thread::spawn(move || {
            std::thread::sleep(2 * SHORT);
            sender.send(Err(io::Error::other("failed"))).unwrap();
        });
        let ended = || Instant::now() >= ended_at;
        let result = await_result(&pending, ended, LONG, LONG).unwrap();
        assert_eq!(result.unwrap_err().to_string(), "failed");
        failing.join().unwrap();
    }

    #[test]
    fn a_failure_without_a_reason_does_not_read_as_one_to_retry() {
        assert!(mount_result(0).is_ok());
        let needs_approval = mount_result(4).unwrap_err().to_string();
        assert!(
            needs_approval.contains("System Settings"),
            "{needs_approval}"
        );
        // What MFMount() sets errno to for the failures it has no result for
        Errno::EAGAIN.set();
        let err = mount_result(-1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().starts_with("MFMount() failed"), "{err}");
        // And for an argument it does not take
        Errno::EINVAL.set();
        let err = mount_result(-1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_mount_point_is_named_as_the_mount_table_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        std::fs::create_dir(real.join("mnt")).unwrap();
        std::os::unix::fs::symlink(real.join("mnt"), real.join("link")).unwrap();
        assert_eq!(
            real_mountpoint(&real.join("link")).unwrap(),
            real.join("mnt")
        );
        assert_eq!(
            real_mountpoint(&real.join("mnt/../link/.")).unwrap(),
            real.join("mnt")
        );
        // One that macFUSE is to create, in a directory that is there
        assert_eq!(
            real_mountpoint(&real.join("link/new")).unwrap(),
            real.join("mnt/new")
        );
        let err = real_mountpoint(&real.join("missing/new")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // Relative to where the process is now
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(real_mountpoint(".".as_ref()).unwrap(), here);
        assert_eq!(
            real_mountpoint("not-there".as_ref()).unwrap(),
            here.join("not-there")
        );
    }

    /// Requests that all read as root's, as before macOS 27, pass a filter for root and the
    /// owner, and would all fail one for the owner
    #[test]
    fn a_session_filters_for_root_and_its_owner_only() {
        assert_eq!(filtered_acl(SessionACL::Owner), SessionACL::All);
        assert_eq!(
            filtered_acl(SessionACL::RootAndOwner),
            SessionACL::RootAndOwner
        );
        assert_eq!(filtered_acl(SessionACL::All), SessionACL::All);
    }

    #[test]
    fn fskit_is_selected_whether_asked_for_or_not() {
        let options = fskit_options(&[MountOption::RO], SessionACL::Owner).unwrap();
        assert_eq!(options, "ro,backend=fskit");
        let asked = [MountOption::CUSTOM("backend=fskit".to_owned())];
        assert_eq!(
            fskit_options(&asked, SessionACL::All).unwrap(),
            "backend=fskit,allow_other"
        );
    }

    #[test]
    fn options_macfuse_does_not_have_are_left_out() {
        let options = [
            MountOption::AutoUnmount,
            MountOption::FSName("hello".to_owned()),
            MountOption::Subtype("hello".to_owned()),
            MountOption::DirSync,
            MountOption::NoAtime,
        ];
        assert_eq!(
            fskit_options(&options, SessionACL::Owner).unwrap(),
            "fsname=hello,noatime,backend=fskit"
        );
        // Whatever is asked for in macFUSE's own words is its to judge
        let custom = [MountOption::CUSTOM("auto_unmount".to_owned())];
        assert_eq!(
            fskit_options(&custom, SessionACL::Owner).unwrap(),
            "auto_unmount,backend=fskit"
        );
    }

    #[test]
    fn another_backend_is_refused() {
        let kernel = [MountOption::CUSTOM("backend=vfs".to_owned())];
        let err = fskit_options(&kernel, SessionACL::Owner).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }
}
