//! macOS mount tests

use std::time::Duration;

use anyhow::Context;
use anyhow::bail;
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

async fn run_test(features: &[Feature], n_threads: usize) -> anyhow::Result<()> {
    eprintln!("\n=== Running test: n_threads={n_threads} ===");

    let mount_dir = CanonicalTempDir::new()?;
    let mount_path = mount_dir.path();

    let hello_exe = cargo_build_example("hello", features).await?;

    eprintln!("Starting hello filesystem...");
    let mut fuse_process = Command::new(&hello_exe)
        .arg(mount_path)
        .args(["--n-threads", &n_threads.to_string()])
        .kill_on_drop(true)
        .spawn()
        .context("Failed to start hello example")?;

    wait_for_fuse_mount(mount_path).await?;

    let hello_path = mount_path.join("hello.txt");
    let content = tokio::fs::read_to_string(&hello_path)
        .await
        .context("Failed to read hello.txt")?;

    if content == "Hello World!\n" {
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

    command_success(["umount", mount_path.to_str().unwrap()]).await?;

    // The session ends with the unmount, on every thread
    let status = tokio::time::timeout(Duration::from_secs(10), fuse_process.wait())
        .await
        .context("hello did not exit within 10s of the unmount")?
        .context("Failed to wait for hello")?;
    if !status.success() {
        bail!("hello exited with {status}");
    }

    green!("OK n_threads={n_threads}");
    Ok(())
}
