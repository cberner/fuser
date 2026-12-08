//! macOS mount tests

use std::path::Path;
use std::time::Duration;

use anyhow::Context;
use anyhow::bail;
use tokio::process::Child;
use tokio::process::Command;

use crate::ansi::green;
use crate::canonical_temp_dir::CanonicalTempDir;
use crate::cargo::cargo_build_example;
use crate::command_utils::command_success;
use crate::features::Feature;
use crate::mount_util::assert_all_threads_handle_requests;
use crate::mount_util::wait_for_fuse_mount;

pub(crate) async fn run_macos_mount_tests() -> anyhow::Result<()> {
    // "experimental-macos-nfs" to test the NFS backend
    let features = match std::env::var("FUSER_FEATURES").ok().as_deref() {
        None | Some("") => vec![],
        Some("experimental-macos-nfs") => vec![Feature::ExperimentalMacosNfs],
        Some(other) => bail!("FUSER_FEATURES={other} is not supported"),
    };

    for n_threads in [1, 4] {
        run_test(&features, n_threads)
            .await
            .with_context(|| format!("Tests failed: n_threads={n_threads}"))?;
    }

    green!("All macOS mount tests passed!");
    Ok(())
}

const HELLO: &str = "Hello World!\n";

/// The hello example, mounted, and what it logs
struct Hello {
    process: Child,
    log_dir: CanonicalTempDir,
}

impl Hello {
    async fn start(features: &[Feature], mount_path: &Path, args: &[&str]) -> anyhow::Result<Self> {
        let log_dir = CanonicalTempDir::new()?;
        let hello_exe = cargo_build_example("hello", features).await?;

        eprintln!("Starting hello filesystem...");
        let process = Command::new(&hello_exe)
            .arg(mount_path)
            .args(args)
            // Shown if the test fails: a mount that does not appear says nothing of why
            .env("RUST_LOG", "debug")
            .stderr(
                std::fs::File::create(log_dir.path().join("hello.log"))
                    .context("Failed to create hello's log")?,
            )
            .kill_on_drop(true)
            .spawn()
            .context("Failed to start hello example")?;
        Ok(Self { process, log_dir })
    }

    /// Shows what hello logged if `result` is a failure
    fn checked(&self, result: anyhow::Result<()>) -> anyhow::Result<()> {
        if result.is_err() {
            let log = std::fs::read_to_string(self.log_dir.path().join("hello.log"));
            eprintln!("hello logged:\n{}", log.unwrap_or_default());
        }
        result
    }

    async fn wait_for_mount(&mut self, mount_path: &Path) -> anyhow::Result<()> {
        tokio::select! {
            mounted = wait_for_fuse_mount(mount_path) => mounted,
            status = self.process.wait() => {
                bail!("hello exited before its mount appeared: {}", status?)
            }
        }
    }

    /// The session ends with the unmount, on every thread
    async fn unmount(&mut self, mount_path: &Path) -> anyhow::Result<()> {
        command_success(["umount", mount_path.to_str().unwrap()]).await?;

        let status = tokio::time::timeout(Duration::from_secs(10), self.process.wait())
            .await
            .context("hello did not exit within 10s of the unmount")?
            .context("Failed to wait for hello")?;
        if !status.success() {
            bail!("hello exited with {status}");
        }
        Ok(())
    }
}

async fn run_test(features: &[Feature], n_threads: usize) -> anyhow::Result<()> {
    eprintln!("\n=== Running test: n_threads={n_threads} ===");

    let mount_dir = CanonicalTempDir::new()?;
    let args = ["--n-threads", &n_threads.to_string()];
    let mut hello = Hello::start(features, mount_dir.path(), &args).await?;
    let result = check_mount(&mut hello, mount_dir.path(), n_threads).await;
    hello.checked(result)
}

async fn check_mount(hello: &mut Hello, mount_path: &Path, n_threads: usize) -> anyhow::Result<()> {
    hello.wait_for_mount(mount_path).await?;

    let hello_path = mount_path.join("hello.txt");
    let content = tokio::fs::read_to_string(&hello_path)
        .await
        .context("Failed to read hello.txt")?;

    if content == HELLO {
        green!("OK reading hello.txt");
    } else {
        bail!(
            "hello.txt content mismatch: expected 'Hello World!', got '{}'",
            content
        );
    }

    if n_threads != 1 {
        assert_all_threads_handle_requests(mount_path, n_threads).await?;
    }

    hello.unmount(mount_path).await?;

    green!("OK n_threads={n_threads}");
    Ok(())
}
