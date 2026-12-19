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
use crate::mnt::mount_table::Mounted;
use crate::mnt::mount_table::Unmounted;

const FRAMEWORK_PATH: &CStr =
    c"/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount";

/// The mount option that selects macFUSE's FSKit backend, which fuser always mounts with
pub(crate) const FSKIT_BACKEND_OPTION: &str = "backend=fskit";

/// How long MFMount() is given to return once the channel has ended, which it does at once
/// when its own failure is what ended it
const ENDED_WAIT: Duration = Duration::from_secs(5);

/// The oldest MFMount that fuser loads, by the build number that Xcode exports from it as
/// `MFMountVersionNumber`: 4 in macFUSE 5.3.3, 5 in 5.4.0 and 6 in 5.5.0, as fuser supports the
/// latest macFUSE only. 5.3.3 also passes on no caller ids, which `SessionACL::Owner` and
/// `SessionACL::RootAndOwner` rely on, and hands the filesystem small writes zero-filled
/// (macfuse/macfuse#1187). MFMount gained no function from 5.3.3 to 5.5.0, so its version is all
/// that tells them apart
const MIN_MFMOUNT_BUILD: f64 = 6.0;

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
             fuser needs macFUSE 5.5.0 or later",
            dl_error()
        ));
    }
    // SAFETY: handle is a valid dlopen handle and the name is NUL-terminated
    let build = unsafe { libc::dlsym(handle, c"MFMountVersionNumber".as_ptr()) }.cast::<f64>();
    check_mfmount_build((!build.is_null()).then(|| {
        // SAFETY: the symbol is the `const double` of Xcode's versioning, which lives as long
        // as the handle, and so for the life of the process
        unsafe { build.read() }
    }))?;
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

/// Refuses an MFMount older than macFUSE 5.5.0's, or one that does not say which it is
fn check_mfmount_build(build: Option<f64>) -> Result<(), String> {
    match build {
        Some(build) if build >= MIN_MFMOUNT_BUILD => Ok(()),
        _ => Err(format!(
            "fuser needs macFUSE 5.5.0 or later, and this macFUSE's MFMount is older \
             (build {}): install the latest macFUSE",
            build.map_or_else(|| "unknown".to_owned(), |build| build.to_string())
        )),
    }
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
                mount_returned(&returned, &mountpoint, !failed);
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
    /// MFMount() mounted the volume: which one, if the mount table listed it
    Mounted(Option<Mounted>),
    /// MFMount() failed, the mount was given up, or the volume was unmounted
    Ended,
}

/// Settles what MFMount() made of the mount, once it has returned
fn mount_returned(progress: &parking_lot::Mutex<Progress>, mountpoint: &CStr, mounted: bool) {
    let mut progress = progress.lock();
    let given_up = *progress == Progress::Ended;
    *progress = Progress::Ended;
    if !mounted {
        return;
    }
    // Asked at once: the path names this volume now, and may name another later
    let volume = mount_table::mounts().and_then(|all| Mounted::on(&all, mountpoint).cloned());
    if !given_up {
        *progress = Progress::Mounted(volume);
    } else if volume.is_some() {
        // Given up before MFMount() returned, which mounted the volume all the same. By
        // force, as nothing orderly can be asked of a volume that nothing serves
        if let Err(err) = nix::mount::unmount(mountpoint, nix::mount::MntFlags::MNT_FORCE) {
            log::warn!("Unmounting {mountpoint:?}, which nothing serves: {err}");
        }
    }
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
        let mut progress = self.progress.lock();
        let unmounted = match &*progress {
            Progress::Mounted(volume) => {
                // The volume as the mount table listed it, if it did
                let is_it = volume
                    .as_ref()
                    .map(|volume| move |mounted: &Mounted| mounted == volume);
                mount_table::unmount_filesystem(mountpoint, is_it, how)?
            }
            // unmount(2) finds nothing mounted yet. The mount fails once the session has ended
            Progress::Mounting | Progress::Ended => Unmounted::Before,
        };
        *progress = Progress::Ended;
        // macFUSE ends the session of a volume that it unmounts. Where it did not, as there
        // was none, or none that is this session's, the session is ended here
        if unmounted == Unmounted::Before {
            self.channel.close();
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
        // Warned of where the session's options are checked
        MountOption::AutoUnmount => false,
        MountOption::DirSync => {
            log::warn!("MountOption::DirSync is ignored: macOS has no such mount option");
            false
        }
        MountOption::Subtype(_) => false,
        _ => true,
    };
    let options: Vec<MountOption> = options.iter().filter(passed_on).cloned().collect();
    let mut args: Vec<String> = options
        .iter()
        .map(crate::mnt::mount_options::option_to_escaped_string)
        .collect();
    if let Some(acl) = acl.to_mount_option() {
        args.push(acl.to_owned());
    }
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

/// Whose requests a session answers, of the users that it was asked to answer.
///
/// macFUSE makes requests of its own, such as the STATFS that it mounts with, and they read as
/// root's. A session cannot tell them from a root user's, so one for its owner answers root
/// too. It is mounted without allow_other all the same, though macFUSE's FSKit backend keeps no
/// user out with or without it: this filter is all that does
pub(crate) fn filtered_acl(acl: crate::SessionACL) -> crate::SessionACL {
    match acl {
        crate::SessionACL::Owner => crate::SessionACL::RootAndOwner,
        acl => acl,
    }
}

/// Refuses a session that tells users apart where macFUSE does not say who makes a request.
///
/// macFUSE's FSKit backend passes on the caller's user and group ids on macOS 27 or later only,
/// from macFUSE 5.4.0 (`load()` requires 5.5.0). Before that every request reads as root's: a
/// session for its owner would refuse them all, and one for root and its owner would refuse none
pub(crate) fn check_caller_ids(acl: crate::SessionACL) -> io::Result<()> {
    caller_ids_known(acl, macos_version().as_deref())
}

fn caller_ids_known(acl: crate::SessionACL, macos_version: Option<&str>) -> io::Result<()> {
    if acl == crate::SessionACL::All {
        return Ok(());
    }
    // A version that cannot be read is held against the session, which would keep nobody out
    // were it older
    let major = macos_version
        .and_then(|version| version.split('.').next())
        .and_then(|major| major.parse().ok());
    if major.is_some_and(|major: u32| major >= 27) {
        return Ok(());
    }
    let this = macos_version.map_or_else(
        || "a version of macOS that could not be read".to_owned(),
        |version| format!("macOS {version}"),
    );
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "SessionACL::{acl:?} needs macOS 27 or later, where macFUSE's FSKit backend says who \
             makes a request: this is {this}, which only SessionACL::All can be mounted on"
        ),
    ))
}

/// The version of macOS, such as "27.0.1"
fn macos_version() -> Option<String> {
    let mut version = [0u8; 32];
    let mut len = version.len();
    // SAFETY: the name is NUL-terminated, and no more than len bytes of version are written
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            version.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return None;
    }
    let version = CStr::from_bytes_until_nul(&version[..len]).ok()?;
    Some(version.to_str().ok()?.to_owned())
}

#[cfg(test)]
mod test {
    use std::io;
    use std::sync::mpsc;
    use std::time::Duration;
    use std::time::Instant;

    use nix::errno::Errno;

    use super::await_result;
    use super::fskit_options;
    use super::mount_result;
    use super::real_mountpoint;
    use crate::MountOption;
    use crate::SessionACL;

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

    /// macFUSE's own requests read as root's, and must be answered
    #[test]
    fn a_session_for_its_owner_answers_root_too() {
        use super::filtered_acl;

        assert_eq!(filtered_acl(SessionACL::Owner), SessionACL::RootAndOwner);
        assert_eq!(
            filtered_acl(SessionACL::RootAndOwner),
            SessionACL::RootAndOwner
        );
        assert_eq!(filtered_acl(SessionACL::All), SessionACL::All);
    }

    /// Before macOS 27 every request reads as root's, whoever makes it
    #[test]
    fn telling_users_apart_needs_macos_27() {
        use super::caller_ids_known;

        for acl in [SessionACL::Owner, SessionACL::RootAndOwner] {
            let err = caller_ids_known(acl, Some("26.7.1")).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
            assert!(err.to_string().contains("macOS 26.7.1"), "{err}");
            for version in [Some("27.0"), Some("27.0.1"), Some("28.1")] {
                assert!(caller_ids_known(acl, version).is_ok(), "{version:?}");
            }
            // Nor is a version that cannot be read taken to be new enough
            let err = caller_ids_known(acl, None).unwrap_err();
            assert!(err.to_string().contains("could not be read"), "{err}");
            for version in [Some(""), Some("x.1")] {
                assert!(caller_ids_known(acl, version).is_err(), "{version:?}");
            }
        }
        for version in [Some("15.4"), None] {
            assert!(caller_ids_known(SessionACL::All, version).is_ok());
        }
    }

    /// fuser supports the latest macFUSE only, and 5.3.3 passes on no caller ids at all
    #[test]
    fn macfuse_older_than_5_5_is_refused() {
        use super::check_mfmount_build;

        // MFMount's builds in macFUSE 5.3.3, 5.4.0 and 5.5.0, and later ones
        for build in [4.0, 5.0] {
            let err = check_mfmount_build(Some(build)).unwrap_err();
            assert!(
                err.contains("5.5.0") && err.contains(&format!("build {build}")),
                "{err}"
            );
        }
        assert!(
            check_mfmount_build(None)
                .unwrap_err()
                .contains("build unknown")
        );
        for build in [6.0, 10.0] {
            assert!(check_mfmount_build(Some(build)).is_ok(), "{build}");
        }
    }
}
