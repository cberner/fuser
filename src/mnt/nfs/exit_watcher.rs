//! What unmounts the filesystem once this process has gone, where `MountOption::AutoUnmount`
//! asks for that, as fusermount3 does on Linux: a shell of its own, which waits for its input to
//! end, then unmounts the filesystem by force. Its input is a pipe whose other end only this
//! process holds, as it is closed on exec, so the kernel closes it as the process finishes
//! exiting: killed, in a crash, or through `std::process::exit`, which drops nothing. The kernel
//! closes a process's descriptors from the highest down, so that end is kept as high as the
//! process's limit on them allows, up to 1023: a file open on the filesystem below it is closed
//! after it, and that close, which waits on the filesystem, ends once the shell has unmounted
//! it. An exit that waits on the filesystem before the pipe is closed, as for a thread inside an
//! open, close or lock there, which no signal interrupts, or for a file open there above the
//! pipe, waits until macOS drops the mount, or someone unmounts it by force. A child that the
//! process forks without exec holds the pipe too, and so keeps the filesystem mounted until it
//! ends.
//!
//! `umount` takes the mount's source to name it by, but unmounts the path that it is mounted on,
//! and so whatever is mounted there last. So the shell unmounts the filesystem only while the
//! mount table lists it last on its mount point, and leaves one mounted over it alone, looking
//! again every few seconds until that has gone. One mounted over it once the table is listed, as
//! `umount` gives the filesystem up to ten seconds to sync before it unmounts the path, is
//! unmounted in its place: only root may unmount a filesystem by its id. It ends once the table
//! lists the filesystem nowhere. `mount` lists the table only once it has looked up every mount
//! point, which, for one inside the filesystem, waits on the server that has gone: a listing is
//! given five seconds, and should two in a row take longer, the shell unmounts the filesystem
//! without one.
//!
//! The shell runs `umount` as a child, not in its own place: macOS's execve looks the process
//! up under its parent, which waits, uninterruptibly, for a parent that is exiting to have
//! closed its files. One held up closing a file on the filesystem never does until the
//! filesystem is unmounted.

use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use nix::errno::Errno;
use nix::fcntl::FcntlArg;
use nix::fcntl::fcntl;

const SHELL: &str = "/bin/sh";
/// Ignores the signals that end a job, as when its terminal closes, so as to outlive this
/// process, then waits for its input to end. Then lists the mount table with `$1`, and while it
/// lists `$3`, a mount's source, last on `$4`, its mount point, unmounts it with `$2`, by force,
/// as its server has gone. Ends where no line lists the source, and otherwise looks again a
/// little later. A mount point that only starts with `$4 (`, as `$4 (2)` does, is no cover: what
/// `mount` prints after a mount point, ` (`, its type and its options, holds no other ` (`, so
/// one after the last ` on $4 (`, which a source may hold too, shows a longer mount point. The
/// name of the user who mounted it, which may hold one, is left out, from the first
/// `, mounted by `, which the type and options do not hold. A mount on `$4` is this one where
/// what comes before that is `$3`: another's source may start as this one's line does.
///
/// `mount` looks up every mount point, to ask whether it is sealed, and for one inside the dead
/// mount, waits on its server until macOS drops the mount, or for good with `deadtimeout=0`. So a
/// listing is killed after five seconds, and its timer once it ends, lest that kill a pid since
/// reused: with SIGKILL, as the shell's children ignore SIGTERM. The timer writes to /dev/null,
/// so that its sleep, which outlives it, holds no end of the pipe that the listing is read from.
/// Two seconds on, macOS has marked the mount unresponsive and, as it has a dead timeout, answers
/// lookups there from its cache, so that the next listing goes through. Should two in a row be
/// held up, the filesystem is unmounted without one: a lookup through a mount that another
/// covers passes into the cover, so mounts inside the filesystem hold a listing up only while it
/// is topmost. A hung mount elsewhere, while it is covered, would have the cover unmounted
/// instead. A listing that fails at once is tried again too, but not counted as held up
const SCRIPT: &str = r#"trap '' HUP INT QUIT TERM
read -r line && exit
set -f
IFS='
'
held=
while :; do
    mounts=$("$1" & l=$!
        { /bin/sleep 5; kill -9 $l; } >/dev/null 2>&1 & t=$!
        wait $l; s=$?; kill -9 $t 2>/dev/null; exit $s)
    case $? in
    0)
        held= last= listed=
        for mount in $mounts; do
            case $mount in
            *" on $4 ("*)
                rest=${mount##*" on $4 ("}
                case ${rest%%", mounted by "*} in
                *" ("*) ;;
                *)
                    if [ "${mount%" on $4 ("*}" = "$3" ]; then
                        last=1 listed=1
                    else
                        last=
                    fi ;;
                esac ;;
            "$3 on "*) listed=1 ;;
            esac
        done
        [ "$last" ] && { "$2" -f "$3"; exit; }
        [ "$listed" ] || exit 0 ;;
    137)
        [ "$held" ] && { "$2" -f "$3"; exit; }
        held=1 ;;
    *) held= ;;
    esac
    /bin/sleep 2
done"#;
/// The highest descriptor that the pipe is kept at, plus one: above the files of most
/// processes, and low enough that the process's table of descriptors stays small
const DESCRIPTORS: RawFd = 1024;
/// How long a dropped watcher waits for its shell to end once killed
const KILL_WAIT: Duration = Duration::from_secs(5);

/// A shell that unmounts the filesystem once this process has gone, unless dropped first
#[derive(Debug)]
pub(super) struct ExitWatcher {
    shell: Child,
    /// The pipe's end that this process holds, whose closing the shell waits for
    input: Option<OwnedFd>,
}

impl ExitWatcher {
    /// Starts the shell, which lists the mount table with `list` once this process has gone,
    /// and unmounts the mount of `source` on `mountpoint`, as the table names both, with
    /// `unmount`
    pub(super) fn spawn(
        list: &Path,
        unmount: &Path,
        source: &str,
        mountpoint: &Path,
    ) -> io::Result<Self> {
        // PROBE: trace the shell to a file
        let trace = std::env::var_os("FUSER_PROBE_TRACE");
        let script = match &trace {
            Some(_) => format!("PS4='+ $(/bin/date +%T) '; set -x\n{SCRIPT}"),
            None => SCRIPT.to_owned(),
        };
        let stderr = match &trace {
            Some(path) => Stdio::from(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?,
            ),
            None => Stdio::null(),
        };
        let mut shell = Command::new(SHELL)
            .args(["-c", &script, "sh"])
            .arg(list)
            .arg(unmount)
            .arg(source)
            .arg(mountpoint)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(stderr)
            // Holding no directory busy, as one on a volume to be ejected
            .current_dir("/")
            // A group of its own, which signals sent to this process's, as on Ctrl-C, miss
            .process_group(0)
            .spawn()
            .map_err(|err| crate::mnt::context(format_args!("running {SHELL}"), err))?;
        let input = shell.stdin.take().map(|input| raised(input.into()));
        Ok(Self { shell, input })
    }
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
    /// Ends the shell without its unmounting anything
    fn drop(&mut self) {
        // Unless it has ended: one that someone else reaped, as where this process ignores
        // SIGCHLD, may have had its pid given to another process since
        if let Ok(None) = self.shell.try_wait() {
            // Its input is kept open until it has ended, so that it never sees that end. Where it
            // cannot be killed, its input is closed instead, and it ends by itself once it finds
            // the filesystem gone
            if self.shell.kill().is_err() {
                self.input = None;
            }
            // Polled rather than waited for: where this process ignores SIGCHLD, the kernel
            // reaps the shell itself, and macOS returns from a wait for it only once this
            // process has no child left
            let deadline = Instant::now() + KILL_WAIT;
            while let Ok(None) = self.shell.try_wait() {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::fs;
    use std::fs::File;
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::ExitStatus;

    use nix::sys::wait::WaitPidFlag;
    use nix::sys::wait::waitpid;
    use nix::unistd::Pid;

    use super::*;

    const SOURCE: &str = "</private/tmp/fuser-nfs.a1b2/socket>:/export";
    /// Which `[1]` would match "/private/tmp/mount 1" in, were it taken for a pattern
    const MOUNTPOINT: &str = "/private/tmp/mount [1]";
    /// A mount point that holds ` (`, as does what `mount` prints after one
    const PARENTHESIZED: &str = "/private/tmp/My Drive (Personal)";
    /// Far longer than what is waited for takes
    const BOUND: Duration = Duration::from_secs(30);
    /// Set for a child process that runs a test here again, in a process of its own
    const CHILD: &str = "FUSER_TEST_EXIT_WATCHER_CHILD";

    /// A line of the mount table, as `mount` lists it
    fn line(source: &str, mountpoint: &str) -> String {
        mounted_by(source, mountpoint, "someone")
    }

    /// A line of the mount table for a mount that `user` made
    fn mounted_by(source: &str, mountpoint: &str, user: &str) -> String {
        format!("{source} on {mountpoint} (nfs, nodev, nosuid, mounted by {user})")
    }

    /// A line of the mount table for a mount that root made, which `mount` names no user of
    fn mounted_by_root(source: &str, mountpoint: &str) -> String {
        format!("{source} on {mountpoint} (apfs, local, journaled)")
    }

    /// What a listing of the mount table does
    enum Listing<'a> {
        /// Lists these mounts
        Table(&'a [String]),
        /// Is held up for longer than the shell waits, as by a mount whose server has gone
        HeldUp,
        /// Fails at once
        Fails,
    }

    /// Stand-ins for `mount`, which notes each listing, and does as the listings it is given
    /// do in turn, the last of them from then on, and for `umount`, which notes what it was
    /// asked to unmount, and by which process. The last listing is to end the shell, as one
    /// that a killed test leaves behind must, within seconds: by unmounting, or by listing no
    /// such mount
    struct StandIns {
        dir: tempfile::TempDir,
    }

    impl StandIns {
        fn new(listings: &[Listing<'_>]) -> Self {
            let stand_ins = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            let mut cases = String::new();
            for (n, listing) in (1..).zip(listings) {
                let action = match listing {
                    Listing::Table(table) => {
                        let name = format!("table.{n}");
                        fs::write(stand_ins.path(&name), table.join("\n") + "\n").unwrap();
                        format!(r#"exec cat "$d/{name}""#)
                    }
                    // A process alone, as `mount` is, which the shell's kill ends: a child
                    // would hold open what the shell reads the listing from
                    Listing::HeldUp => "exec /bin/sleep 30".to_owned(),
                    Listing::Fails => "exit 1".to_owned(),
                };
                let case = if n == listings.len() {
                    "*".to_owned()
                } else {
                    n.to_string()
                };
                cases += &format!("{case}) {action} ;;\n");
            }
            let head = r#"d=${0%/*}; echo >> "$d/listed"; case $(($(wc -l < "$d/listed"))) in"#;
            stand_ins.script("mount", &format!("{head}\n{cases}esac"));
            let unmount = r#"echo "$@" > "${0%/*}/unmounted"; echo $PPID > "${0%/*}/unmounted.by""#;
            stand_ins.script("umount", unmount);
            stand_ins
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Written by a shell of its own: a child that another test forks meanwhile holds the
        /// files that this process has open until it execs, and would keep it from being run
        fn script(&self, name: &str, body: &str) {
            let write = r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod +x "$0""#;
            let written = Command::new(SHELL)
                .args(["-c", write])
                .arg(self.path(name))
                .arg(body)
                .status();
            assert!(written.unwrap().success());
        }

        fn watch(&self) -> ExitWatcher {
            self.watch_on(MOUNTPOINT)
        }

        fn watch_on(&self, mountpoint: &str) -> ExitWatcher {
            let (list, unmount) = (self.path("mount"), self.path("umount"));
            ExitWatcher::spawn(&list, &unmount, SOURCE, Path::new(mountpoint)).unwrap()
        }

        /// How many times the mount table was listed
        fn listings(&self) -> usize {
            fs::read_to_string(self.path("listed")).map_or(0, |listed| listed.lines().count())
        }

        /// The arguments that `umount` was run with, if it was
        fn unmounted(&self) -> Option<String> {
            fs::read_to_string(self.path("unmounted")).ok()
        }

        /// The process that ran `umount`, if one did
        fn unmounted_by(&self) -> Option<u32> {
            let by = fs::read_to_string(self.path("unmounted.by")).ok()?;
            by.trim().parse().ok()
        }
    }

    /// Waits for `condition`, which should hold within `BOUND`
    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + BOUND;
        while !condition() {
            assert!(Instant::now() < deadline, "not within {BOUND:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// How the shell ended, which it should within `BOUND`
    fn ended(watcher: &mut ExitWatcher) -> ExitStatus {
        let mut status = None;
        until(|| {
            status = watcher.shell.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }

    /// Waits for all that the shell started, in its process group, to have ended too, as it
    /// should within `BOUND`: a timer's sleep outlives the listing that it times by seconds
    fn left_nothing(watcher: &ExitWatcher) {
        let group = watcher.shell.id() as libc::pid_t;
        until(|| !runs_in(group));
    }

    /// Whether a process of the group `group` runs still. One that has ended does not, though
    /// nothing may reap it, as where orphans go to a process that never waits for them: Linux
    /// counts such a process in kill(2), so /proc is read there instead
    #[cfg(target_os = "linux")]
    fn runs_in(group: libc::pid_t) -> bool {
        let group = group.to_string();
        fs::read_dir("/proc").unwrap().flatten().any(|process| {
            let stat = fs::read_to_string(process.path().join("stat")).unwrap_or_default();
            // After the command's name, in parentheses: the state, the parent and the group
            let fields: Vec<&str> = stat
                .rsplit_once(')')
                .map_or(Vec::new(), |(_, after)| after.split_whitespace().collect());
            matches!(fields.as_slice(), [state, _, pgrp, ..] if *state != "Z" && *pgrp == group)
        })
    }

    /// Whether a process of the group `group` runs still: macOS's kill(2) skips one that has
    /// ended, and fails with EPERM for a group of such alone
    #[cfg(not(target_os = "linux"))]
    fn runs_in(group: libc::pid_t) -> bool {
        // SAFETY: a signal of 0 is not sent, only checked for
        let checked = unsafe { libc::killpg(group, 0) };
        checked == 0
    }

    /// Unmounted with `umount -f`, by its source
    fn unmounted_by_force() -> String {
        format!("-f {SOURCE}\n")
    }

    /// How many listings a shell that watches the filesystem on `mountpoint` takes once this
    /// process lets go of it, with `listings`, and what it unmounts the filesystem with, if it
    /// does
    fn watched(mountpoint: &str, listings: &[Listing<'_>]) -> (usize, Option<String>) {
        let stand_ins = StandIns::new(listings);
        let mut watcher = stand_ins.watch_on(mountpoint);
        drop(watcher.input.take());
        assert!(ended(&mut watcher).success());
        (stand_ins.listings(), stand_ins.unmounted())
    }

    #[test]
    fn the_shell_unmounts_the_filesystem_once_this_process_lets_go_of_the_pipe() {
        let stand_ins = StandIns::new(&[Listing::Table(&[
            line("/dev/disk3s1s1", "/"),
            // Under it, and so left there
            line("map auto_home", MOUNTPOINT),
            line(SOURCE, MOUNTPOINT),
            line("/dev/disk4s1", "/private/tmp/mount 1"),
        ])]);
        let mut watcher = stand_ins.watch();
        let pid = Pid::from_raw(watcher.shell.id() as i32);
        assert_eq!(nix::unistd::getpgid(Some(pid)).unwrap(), pid);
        // Sent the signals that end a job once it ignores them, which /proc tells here
        #[cfg(target_os = "linux")]
        {
            let ignoring = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM]
                .into_iter()
                .fold(0_u64, |mask, signal| mask | (1 << (signal - 1)));
            let ignored = || {
                let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
                let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
                u64::from_str_radix(mask.unwrap().trim(), 16).unwrap()
            };
            until(|| ignored() & ignoring == ignoring);
            let kill = "for signal in HUP INT QUIT TERM; do kill -s $signal \"$0\"; done";
            let killed = Command::new(SHELL)
                .args(["-c", kill, &pid.to_string()])
                .status();
            assert!(killed.unwrap().success());
        }
        // A child started since, which does not end with this process, holds no end of it
        let mut child = Command::new("cat").stdin(Stdio::piped()).spawn().unwrap();
        assert_eq!(stand_ins.listings(), 0);
        // As the kernel closes it once this process has gone
        let closed = Instant::now();
        drop(watcher.input.take());
        // Not held up by the timer that bounds the listing, whose sleep lasts five seconds
        until(|| stand_ins.unmounted().is_some());
        let elapsed = closed.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert!(ended(&mut watcher).success());
        left_nothing(&watcher);
        assert_eq!(stand_ins.unmounted(), Some(unmounted_by_force()));
        // In a child: run in the shell's place, it would wait on this process as it exits
        assert_eq!(stand_ins.unmounted_by(), Some(watcher.shell.id()));
        assert_eq!(stand_ins.listings(), 1);
        assert!(child.try_wait().unwrap().is_none());
        drop(child.stdin.take());
        child.wait().unwrap();
    }

    /// Which unmounting the filesystem would unmount in its place: left alone, and looked at
    /// again, until it has gone, as it does by itself, after the second listing
    #[test]
    fn a_filesystem_mounted_over_is_unmounted_once_uncovered() {
        let covered = [line(SOURCE, MOUNTPOINT), line("cover", MOUNTPOINT)];
        let uncovered = [line(SOURCE, MOUNTPOINT)];
        let listings = [
            Listing::Table(&covered),
            Listing::Table(&covered),
            Listing::Table(&uncovered),
        ];
        assert_eq!(
            watched(MOUNTPOINT, &listings),
            (3, Some(unmounted_by_force()))
        );
    }

    /// As where the name of the user who mounted it holds ` (`, even before `, mounted by `
    #[test]
    fn a_filesystem_mounted_over_by_any_user_is_left_alone() {
        for user in ["someone (else)", "someone (else), mounted by another"] {
            let covered = [
                line(SOURCE, MOUNTPOINT),
                line("/dev/disk5s1", &format!("{MOUNTPOINT} (2)")),
                mounted_by("cover", MOUNTPOINT, user),
            ];
            let uncovered = [line(SOURCE, MOUNTPOINT)];
            let listings = [
                Listing::Table(&covered),
                Listing::Table(&covered),
                Listing::Table(&uncovered),
            ];
            assert_eq!(
                watched(MOUNTPOINT, &listings),
                (3, Some(unmounted_by_force())),
                "{user}"
            );
        }
    }

    /// As where the cover's source holds what `mount` prints between a source and this mount
    /// point, or after one, as a name that a filesystem gives itself may: even this one's line
    /// as it starts
    #[test]
    fn a_filesystem_mounted_over_by_one_named_like_a_mount_is_left_alone() {
        let covers = [
            line(&format!("cover on {MOUNTPOINT} (x"), MOUNTPOINT),
            mounted_by_root(&format!("cover on {MOUNTPOINT} (x"), MOUNTPOINT),
            line(&format!("{SOURCE} on {MOUNTPOINT} (x"), MOUNTPOINT),
            mounted_by_root("Volume (2), mounted by someone", MOUNTPOINT),
        ];
        for cover in covers {
            let covered = [line(SOURCE, MOUNTPOINT), cover.clone()];
            let uncovered = [line(SOURCE, MOUNTPOINT)];
            let listings = [
                Listing::Table(&covered),
                Listing::Table(&covered),
                Listing::Table(&uncovered),
            ];
            assert_eq!(
                watched(MOUNTPOINT, &listings),
                (3, Some(unmounted_by_force())),
                "{cover}"
            );
        }
    }

    /// As on a mount point that holds ` (`
    #[test]
    fn a_filesystem_mounted_over_one_named_with_parentheses_is_left_alone() {
        let covered = [line(SOURCE, PARENTHESIZED), line("cover", PARENTHESIZED)];
        let uncovered = [line(SOURCE, PARENTHESIZED)];
        let listings = [
            Listing::Table(&covered),
            Listing::Table(&covered),
            Listing::Table(&uncovered),
        ];
        assert_eq!(
            watched(PARENTHESIZED, &listings),
            (3, Some(unmounted_by_force()))
        );
    }

    /// One mounted since on a mount point that begins with this one's and ` (`, as where a
    /// second is named "<mount point> (2)", is no cover. Were it taken for one, the next
    /// listing would find the filesystem gone
    #[test]
    fn a_filesystem_mounted_beside_is_no_cover() {
        for mountpoint in [MOUNTPOINT, PARENTHESIZED] {
            let besides = [
                line("/dev/disk5s1", &format!("{mountpoint} (2)")),
                mounted_by_root("Volume, mounted by someone", &format!("{mountpoint} (2)")),
            ];
            for beside in besides {
                let both = [line(SOURCE, mountpoint), beside.clone()];
                let gone = [beside.clone()];
                let listings = [Listing::Table(&both), Listing::Table(&gone)];
                assert_eq!(
                    watched(mountpoint, &listings),
                    (1, Some(unmounted_by_force())),
                    "{beside}"
                );
            }
        }
    }

    #[test]
    fn a_filesystem_unmounted_already_is_left_alone() {
        let gone = [
            line("/dev/disk3s1s1", "/"),
            // What was mounted on the mount point since
            line("map auto_home", MOUNTPOINT),
            line(&format!("{SOURCE}2"), "/private/tmp/other"),
        ];
        assert_eq!(watched(MOUNTPOINT, &[Listing::Table(&gone)]), (1, None));
    }

    /// As where `mount` waits on a filesystem mounted inside one whose server has gone, until
    /// macOS drops that, or for good: the filesystem is unmounted without a listing
    #[test]
    fn a_filesystem_is_unmounted_where_the_mount_table_cannot_be_listed() {
        let stand_ins = StandIns::new(&[Listing::HeldUp]);
        let mut watcher = stand_ins.watch();
        let closed = Instant::now();
        drop(watcher.input.take());
        assert!(ended(&mut watcher).success());
        // Five seconds for each listing, and two between them
        assert!(closed.elapsed() >= Duration::from_secs(12));
        assert_eq!(stand_ins.listings(), 2);
        assert_eq!(stand_ins.unmounted(), Some(unmounted_by_force()));
        // Nor any listing, which the shell kills
        left_nothing(&watcher);
    }

    /// As once macOS has marked the mount unresponsive, and answers from its cache
    #[test]
    fn a_listing_held_up_is_tried_again() {
        let uncovered = [line(SOURCE, MOUNTPOINT)];
        let listings = [Listing::HeldUp, Listing::Table(&uncovered)];
        assert_eq!(
            watched(MOUNTPOINT, &listings),
            (2, Some(unmounted_by_force()))
        );
    }

    /// Unless two listings in a row are held up
    #[test]
    fn a_filesystem_mounted_over_is_left_alone_after_a_listing_held_up() {
        let covered = [line(SOURCE, MOUNTPOINT), line("cover", MOUNTPOINT)];
        let uncovered = [line(SOURCE, MOUNTPOINT)];
        let listings = [
            Listing::HeldUp,
            Listing::Table(&covered),
            Listing::HeldUp,
            Listing::Table(&uncovered),
        ];
        assert_eq!(
            watched(MOUNTPOINT, &listings),
            (4, Some(unmounted_by_force()))
        );
    }

    /// Tried again, but not counted as held up, nor are two held up on either side of it
    #[test]
    fn a_listing_that_fails_at_once_is_tried_again() {
        let uncovered = [line(SOURCE, MOUNTPOINT)];
        let listings = [
            Listing::HeldUp,
            Listing::Fails,
            Listing::HeldUp,
            Listing::Table(&uncovered),
        ];
        assert_eq!(
            watched(MOUNTPOINT, &listings),
            (4, Some(unmounted_by_force()))
        );
    }

    #[test]
    fn the_pipe_is_kept_above_the_files_this_process_opens() {
        let stand_ins = StandIns::new(&[Listing::Table(&[line(SOURCE, MOUNTPOINT)])]);
        let open = || File::open("/dev/null").unwrap();
        let before: Vec<File> = (0..4).map(|_| open()).collect();
        // Of two mounts, as one process may have
        let [mut watcher, other] = [stand_ins.watch(), stand_ins.watch()];
        let after: Vec<File> = (0..8).map(|_| open()).collect();
        for pipe in [&watcher, &other].map(|watcher| watcher.input.as_ref().unwrap().as_raw_fd()) {
            assert!(pipe < DESCRIPTORS);
            for file in before.iter().chain(&after).map(AsRawFd::as_raw_fd) {
                assert!(pipe > file, "{pipe} is below {file}");
            }
        }
        // And is still the end that the shell waits for
        drop(watcher.input.take());
        assert!(ended(&mut watcher).success());
        assert_eq!(stand_ins.unmounted(), Some(unmounted_by_force()));
    }

    #[test]
    fn a_dropped_watcher_unmounts_nothing_and_leaves_no_zombie() {
        let stand_ins = StandIns::new(&[Listing::Table(&[line(SOURCE, MOUNTPOINT)])]);
        let watcher = stand_ins.watch();
        let pid = Pid::from_raw(watcher.shell.id() as i32);
        drop(watcher);
        assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)), Err(Errno::ECHILD));
        assert_eq!(stand_ins.listings(), 0);
        assert_eq!(stand_ins.unmounted(), None);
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
    /// none is left: dropping a watcher waits for its shell no longer than it takes to end all
    /// the same, while another child lives on
    #[test]
    fn a_watcher_is_dropped_at_once_where_this_process_ignores_sigchld() {
        if std::env::var_os(CHILD).is_none() {
            rerun("a_watcher_is_dropped_at_once_where_this_process_ignores_sigchld");
            return;
        }
        // SAFETY: nothing in this process, which runs this test alone, handles SIGCHLD
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let watch = || {
            let (list, unmount) = (Path::new("/usr/bin/true"), Path::new("/usr/bin/false"));
            ExitWatcher::spawn(list, unmount, SOURCE, Path::new(MOUNTPOINT)).unwrap()
        };
        let [watcher, other] = [watch(), watch()];
        drop(watcher);
        drop(other);
    }
}
