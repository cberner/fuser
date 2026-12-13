//! Waiting for `mount_nfs` to end.

use std::io;
use std::io::Read;
use std::process::Child;
use std::process::ExitStatus;
use std::time::Duration;

/// How much of what the process writes to its standard error is kept
const OUTPUT_KEPT: u64 = 64 * 1024;

/// Waits for `child` to end, killing it once `cancelled`. Returns how it ended and, unless it
/// succeeded, what it wrote to its standard error, which is to be a pipe. That is read while
/// the process runs: a pipe holds only so much, and a process that waits to write more does
/// not end
pub(super) fn wait(
    mut child: Child,
    cancelled: impl Fn() -> bool,
) -> io::Result<(ExitStatus, String)> {
    let output = child.stderr.take();
    let output = output.map(|pipe| std::thread::spawn(move || read_output(pipe)));
    let mut killed = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if !killed && cancelled() {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.success() {
        return Ok((status, String::new()));
    }
    let output = output.and_then(|output| output.join().ok());
    Ok((status, output.unwrap_or_default()))
}

/// Reads all that `pipe` carries, and returns the start of it
fn read_output(mut pipe: impl Read) -> String {
    let mut kept = Vec::new();
    let _ = pipe.by_ref().take(OUTPUT_KEPT).read_to_end(&mut kept);
    let _ = io::copy(&mut pipe, &mut io::sink());
    String::from_utf8_lossy(&kept).into_owned()
}

#[cfg(test)]
mod test {
    use std::io::Write;
    use std::process::Command;
    use std::process::Stdio;
    use std::time::Instant;

    use super::*;

    /// Set for this test binary run again as the process that is waited for
    const WRITES: &str = "FUSER_TEST_WRITES_TO_STDERR";

    #[test]
    fn what_a_process_writes_is_read_while_it_runs() {
        // More than a pipe holds, and then it fails
        if std::env::var_os(WRITES).is_some() {
            let mut stderr = io::stderr();
            stderr.write_all(b"failed").unwrap();
            stderr.write_all(&[b'.'; 1 << 20]).unwrap();
            std::process::exit(7);
        }
        let name = "what_a_process_writes_is_read_while_it_runs";
        let module = module_path!().split_once("::").unwrap().1;
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}"), "--nocapture"])
            .env(WRITES, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Killed in the end, should it wait to write
        let started = Instant::now();
        let (status, output) = wait(child, || started.elapsed() > Duration::from_secs(10)).unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(output.len() as u64, OUTPUT_KEPT);
        assert!(output.starts_with("failed."));
    }
}
