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
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use nix::errno::Errno;

const FRAMEWORK_PATH: &CStr =
    c"/Library/Filesystems/macfuse.fs/Contents/Frameworks/MFMount.framework/MFMount";

/// The mount option that selects macFUSE's FSKit backend, which fuser always mounts with
pub(crate) const FSKIT_BACKEND_OPTION: &str = "backend=fskit";

type MFTypeRef = *mut c_void;

type RetainFn = unsafe extern "C" fn(MFTypeRef) -> MFTypeRef;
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
    retain: RetainFn,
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
        retain: symbol!("MFRetain", RetainFn),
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
        // SAFETY: the channel is valid
        let retained = SendPtr(unsafe { (api.retain)(channel.channel.as_ptr()) });
        let mountpoint = mountpoint.to_owned();
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("fuser-mfmount".to_owned())
            .spawn(move || {
                let retained = retained;
                log::debug!("MFMount({mountpoint:?}, {options:?})");
                // quiet: report failures through the result rather than dialogs
                // SAFETY: all pointers are valid for the duration of the call
                let result =
                    unsafe { (api.mount)(retained.0, mountpoint.as_ptr(), options.as_ptr(), true) };
                let result = mount_result(result);
                if let Err(err) = &result {
                    log::error!("{err}");
                    // Wake the wait below, or a session waiting for requests
                    // SAFETY: the channel is valid
                    unsafe { (api.channel_interrupt)(retained.0) };
                } else {
                    log::debug!("MFMount() succeeded");
                }
                let _ = tx.send(result);
                // SAFETY: balances the retain above
                unsafe { (api.release)(retained.0) };
            })?;

        loop {
            match rx.try_recv() {
                Ok(result) => {
                    return result.map(|()| {
                        let pending = PendingMount::new(&channel, None);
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
                let pending = PendingMount::new(&channel, Some(rx));
                return Ok((channel, pending));
            }
            if ready < 0 && Errno::last() != Errno::EINTR {
                return Err(io::Error::last_os_error());
            }
        }
    }

    /// Ends the connection, which tells macFUSE that nothing serves the volume any more:
    /// what is asked of it then fails, rather than wait for an answer
    pub(crate) fn close(&self) {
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

struct SendPtr(MFTypeRef);

// SAFETY: MFMount objects may be used from any thread
unsafe impl Send for SendPtr {}

/// MFMount()'s result, which comes once the session has answered the volume's first requests
#[derive(Debug)]
pub(crate) struct PendingMount {
    /// None once MFMount() has returned
    result: parking_lot::Mutex<Option<mpsc::Receiver<io::Result<()>>>>,
    channel: Arc<ChannelRef>,
}

impl PendingMount {
    fn new(channel: &MfChannel, result: Option<mpsc::Receiver<io::Result<()>>>) -> Self {
        PendingMount {
            result: parking_lot::Mutex::new(result),
            channel: Arc::clone(&channel.channel),
        }
    }

    /// Closes the channel, which ends the session, and a mount not yet complete with it:
    /// unmount(2) cannot, with nothing mounted yet
    pub(crate) fn cancel(&self) {
        self.channel.close();
    }

    /// Waits, for at most `timeout`, for MFMount() to return: the volume is then reachable at
    /// the mount point, or failed to mount. The session must be running meanwhile. Once it
    /// has returned, this returns `Ok` at once
    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<()> {
        let mut receiver = self.result.lock();
        let Some(pending) = receiver.as_ref() else {
            return Ok(());
        };
        let result = match pending.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MFMount() did not return",
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(io::Error::other("MFMount() thread exited"))
            }
        };
        *receiver = None;
        result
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

/// Whose requests a session answers, of the users that it was asked to answer.
///
/// macFUSE makes requests of its own, such as the STATFS that it mounts with, and they read as
/// root's. A session cannot tell them from a root user's, so one for its owner answers root
/// too. It is mounted without allow_other all the same, which leaves it to macFUSE whether
/// root reaches the volume
pub(crate) fn filtered_acl(acl: crate::SessionACL) -> crate::SessionACL {
    match acl {
        crate::SessionACL::Owner => crate::SessionACL::RootAndOwner,
        acl => acl,
    }
}

/// Refuses a session that tells users apart where macFUSE does not say who makes a request.
///
/// macFUSE's FSKit backend passes on the caller's user and group ids on macOS 27 or later only.
/// Before that every request reads as root's: a session for its owner would refuse them all,
/// and one for root and its owner would refuse none
pub(crate) fn check_caller_ids(acl: crate::SessionACL) -> io::Result<()> {
    caller_ids_known(acl, macos_version().as_deref())
}

fn caller_ids_known(acl: crate::SessionACL, macos_version: Option<&str>) -> io::Result<()> {
    // A version that cannot be read is not held against the session
    let Some(version) = macos_version else {
        return Ok(());
    };
    let major = version
        .split('.')
        .next()
        .and_then(|major| major.parse().ok());
    if acl == crate::SessionACL::All || major.is_none_or(|major: u32| major >= 27) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "SessionACL::{acl:?} needs macOS 27 or later, where macFUSE's FSKit backend says who \
             makes a request: this is macOS {version}, which only SessionACL::All can be mounted on"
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
    use super::fskit_options;
    use crate::MountOption;
    use crate::SessionACL;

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
            for version in [Some("27.0"), Some("27.0.1"), Some("28.1"), None] {
                assert!(caller_ids_known(acl, version).is_ok(), "{version:?}");
            }
        }
        assert!(caller_ids_known(SessionACL::All, Some("15.4")).is_ok());
    }
}
