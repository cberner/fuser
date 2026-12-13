//! Waiting for mount_nfs while allowing cancellation and draining diagnostics.

use std::io;
use std::io::Read;
use std::process::Child;
use std::process::ExitStatus;
use std::time::Duration;

use nix::fcntl::FcntlArg;
use nix::fcntl::OFlag;
use nix::fcntl::fcntl;

const STDERR_LIMIT: usize = 64 * 1024;

/// Keep draining after the diagnostic buffer fills. A bounded batch lets
/// cancellation make progress even if the child writes continuously.
fn drain(pipe: &mut impl Read, stderr: &mut Vec<u8>) {
    let mut buf = [0; 8192];
    for _ in 0..32 {
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => stderr.extend_from_slice(&buf[..n.min(STDERR_LIMIT - stderr.len())]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

pub(super) fn wait(
    mut child: Child,
    cancelled: impl Fn() -> bool,
) -> io::Result<(ExitStatus, Vec<u8>)> {
    let mut pipe = child.stderr.take().expect("mount_nfs stderr is piped");
    if let Err(err) = fcntl(&pipe, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err.into());
    }
    let mut stderr = Vec::new();
    let mut killed = false;
    loop {
        let status = child.try_wait()?;
        drain(&mut pipe, &mut stderr);
        if let Some(status) = status {
            return Ok((status, stderr));
        }
        if !killed && cancelled() {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod test {
    use std::process::Command;
    use std::process::Stdio;
    use std::time::Instant;

    use super::*;

    #[test]
    fn diagnostics_larger_than_a_pipe_do_not_block_exit() {
        let child = Command::new("/bin/sh")
            .args([
                "-c",
                "printf failure >&2; dd if=/dev/zero bs=1024 count=512 >&2; exit 7",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let (status, stderr) = wait(child, || start.elapsed() > Duration::from_secs(10)).unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(stderr.len(), STDERR_LIMIT);
        assert!(stderr.starts_with(b"failure"));
    }

    #[test]
    fn cancellation_kills_a_helper_with_silent_stderr() {
        let child = Command::new("/bin/sh")
            .args(["-c", "exec sleep 10"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (status, _) = wait(child, || true).unwrap();
        assert!(!status.success());
    }
}
