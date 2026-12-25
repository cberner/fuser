//! BSD mount tests

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::time::Duration;
use std::time::Instant;

use anyhow::Context;
use anyhow::bail;
use anyhow::ensure;
use tokio::process::Command;

use crate::ansi::green;
use crate::canonical_temp_dir::CanonicalTempDir;
use crate::cargo::cargo_build_example;
use crate::command_utils::command_success;
use crate::mount_util::wait_for_fuse_mount;

pub(crate) async fn run_bsd_mount_tests() -> anyhow::Result<()> {
    test_hello().await?;
    test_inval_entry().await?;

    green!("All BSD mount tests passed!");
    Ok(())
}

async fn test_hello() -> anyhow::Result<()> {
    let mount_dir = CanonicalTempDir::new()?;
    let mount_path = mount_dir.path();

    let hello_exe = cargo_build_example("hello", &[]).await?;

    eprintln!("Starting hello filesystem...");
    let mut fuse_process = Command::new(&hello_exe)
        .args([mount_path])
        .kill_on_drop(true)
        .spawn()
        .context("Failed to start hello example")?;

    wait_for_fuse_mount(mount_dir.path()).await?;

    let hello_path = mount_dir.path().join("hello.txt");
    let content = tokio::fs::read_to_string(&hello_path)
        .await
        .context("Failed to read hello.txt")?;

    if content == "Hello World!\n" {
        green!("OK");
    } else {
        bail!(
            "hello.txt content mismatch: expected 'Hello World!', got '{}'",
            content
        );
    }

    command_success(["umount", mount_path.to_str().unwrap()]).await?;

    fuse_process
        .kill()
        .await
        .context("Failed to kill FUSE process")?;

    Ok(())
}

/// The kernel drops a cached name when `Notifier::inval_entry()` asks it to, and the filesystem
/// carries on
async fn test_inval_entry() -> anyhow::Result<()> {
    let mount_dir = CanonicalTempDir::new()?;
    let mount_path = mount_dir.path();

    let exe = cargo_build_example("notify_inval_entry", &[]).await?;

    eprintln!("Starting notify_inval_entry filesystem...");
    // Its only file is renamed every second. The timeout is long enough that only the
    // notification can make the kernel forget the old name
    let mut fuse_process = Command::new(&exe)
        .args(["--timeout", "3600"])
        .arg(mount_path)
        .kill_on_drop(true)
        .spawn()
        .context("Failed to start notify_inval_entry example")?;

    wait_for_fuse_mount(mount_path).await?;

    let start = Instant::now();
    let mut cached = None;
    loop {
        // Were it to exit, its mount would go, and the name with it
        if let Some(status) = fuse_process.try_wait()? {
            bail!("notify_inval_entry exited: {status}");
        }
        let name = match &cached {
            Some(name) => name,
            None => &only_entry(mount_path).await?,
        };
        match tokio::fs::metadata(mount_path.join(name)).await {
            Ok(_) => cached = Some(name.clone()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Without a cached name, the file was renamed since the directory was read
                if cached.is_some() {
                    break;
                }
            }
            Err(e) => return Err(e).context("Failed to stat the file"),
        }
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "The kernel still has the old name cached after 10s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Still served, by the new name
    only_entry(mount_path).await?;
    green!("OK");

    command_success(["umount", mount_path.to_str().unwrap()]).await?;

    fuse_process
        .kill()
        .await
        .context("Failed to kill FUSE process")?;

    Ok(())
}

async fn only_entry(dir: &Path) -> anyhow::Result<OsString> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let entry = entries.next_entry().await?.context("Directory is empty")?;
    Ok(entry.file_name())
}
