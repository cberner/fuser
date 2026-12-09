//! macOS mount tests

use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use anyhow::bail;
use anyhow::ensure;
use nix::unistd::Uid;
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

    // --auto-unmount is how an example is asked to allow every user. It is first: a user who is
    // allowed shows that being refused, below, is the session's doing
    run_acl_test(&features, &["--auto-unmount"], true, Some(true))
        .await
        .context("Tests failed: SessionACL::All")?;
    run_acl_test(&features, &["--allow-root"], false, Some(true))
        .await
        .context("Tests failed: SessionACL::RootAndOwner")?;
    // A session for its owner answers root's requests with macFUSE, whose own read as root's.
    // Whether root reaches a mount without allow_other is then macFUSE's to say
    let nfs = features.contains(&Feature::ExperimentalMacosNfs);
    let root = nfs.then_some(Uid::effective().is_root());
    run_acl_test(&features, &[], false, root)
        .await
        .context("Tests failed: SessionACL::Owner")?;

    green!("All macOS mount tests passed!");
    Ok(())
}

const HELLO: &str = "Hello World!\n";

/// The hello example, mounted, and what it logs
struct Hello {
    process: Child,
    log_dir: CanonicalTempDir,
    mount_path: PathBuf,
}

/// Kills hello and unmounts what it leaves, by force, as after a test that failed: a mount
/// that nothing serves would otherwise hold up whatever looks at it, such as the removal of
/// the directory it is on
impl Drop for Hello {
    fn drop(&mut self) {
        let _ = self.process.start_kill();
        // Fails where nothing is mounted, as after a test that passed
        let _ = std::process::Command::new("/sbin/umount")
            .arg("-f")
            .arg(&self.mount_path)
            .output();
    }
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
        Ok(Self {
            process,
            log_dir,
            mount_path: mount_path.to_owned(),
        })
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

/// Mounts hello with `acl_args` and checks who reads from it: another user if `other`, root if
/// `root`, which is only shown where it is `None`, and the owner
async fn run_acl_test(
    features: &[Feature],
    acl_args: &[&str],
    other: bool,
    root: Option<bool>,
) -> anyhow::Result<()> {
    eprintln!(
        "\n=== Running test: SessionACL, hello {} ===",
        acl_args.join(" ")
    );

    let mount_dir = CanonicalTempDir::for_all_users()?;
    let mut hello = Hello::start(features, mount_dir.path(), acl_args).await?;
    let result = check_acl(&mut hello, mount_dir.path(), other, root).await;
    hello.checked(result)
}

async fn check_acl(
    hello: &mut Hello,
    mount_path: &Path,
    other: bool,
    root: Option<bool>,
) -> anyhow::Result<()> {
    hello.wait_for_mount(mount_path).await?;

    // The other user comes first, when nothing that the owner or root was given is cached
    let hello_path = mount_path.join("hello.txt");
    check_read_as("nobody", &hello_path, Some(other)).await?;
    check_read_as("root", &hello_path, root).await?;

    let content = tokio::fs::read_to_string(&hello_path)
        .await
        .context("Failed to read hello.txt as its owner")?;
    ensure!(content == HELLO, "The owner read '{content}'");
    green!("OK the owner can read");

    hello.unmount(mount_path).await
}

/// Reads `path` as `user`, who must be able to if `allowed`, and unable to if not
async fn check_read_as(user: &str, path: &Path, allowed: Option<bool>) -> anyhow::Result<()> {
    match (read_as(user, path).await?, allowed) {
        (Ok(()), Some(true)) => green!("OK {user} can read"),
        (Err(error), Some(false)) => green!("OK {user} cannot read: {error}"),
        (Ok(()), None) => eprintln!("{user} can read"),
        (Err(error), None) => eprintln!("{user} cannot read: {error}"),
        (Ok(()), Some(false)) => bail!("{user} should not be able to read {}", path.display()),
        (Err(error), Some(true)) => bail!("{user} should be able to read: {error}"),
    }
    Ok(())
}

/// Whether `user` can read `path`, and the error of cat if not. It switches users with sudo,
/// which must not ask for a password
async fn read_as(user: &str, path: &Path) -> anyhow::Result<Result<(), String>> {
    let output = Command::new("sudo")
        .args(["-n", "-u", user, "cat"])
        .arg(path)
        .output()
        .await
        .context("Failed to run sudo")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        ensure!(stdout == HELLO, "{user} read '{stdout}'");
        return Ok(Ok(()));
    }
    // The failure must be cat's: one of sudo's says nothing of the mount
    ensure!(
        stderr.starts_with("cat:"),
        "Failed to run cat as {user}: {}, {stderr}",
        output.status
    );
    Ok(Err(stderr.trim().to_owned()))
}
