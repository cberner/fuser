fn main() {
    // Register rustc cfg for switching between mount implementations.
    println!(
        "cargo::rustc-check-cfg=cfg(fuser_mount_impl, values(\"pure-rust\", \"libfuse2\", \"libfuse3\", \"macos-no-mount\", \"nfs\"))"
    );
    // macFUSE's FSKit backend, mounted through its MFMount framework
    println!("cargo::rustc-check-cfg=cfg(fuser_macfuse_fskit)");

    let target_os =
        std::env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS should be set");

    if matches!(
        target_os.as_str(),
        "linux" | "android" | "freebsd" | "dragonfly" | "openbsd" | "netbsd"
    ) && cfg!(not(feature = "libfuse"))
    {
        println!("cargo::rustc-cfg=fuser_mount_impl=\"pure-rust\"");
    } else if target_os == "macos" {
        if cfg!(feature = "experimental-macos-nfs") {
            // Mounts through macOS's own NFS client: nothing to link
            println!("cargo::rustc-cfg=fuser_mount_impl=\"nfs\"");
        } else if cfg!(feature = "macos-no-mount") {
            println!("cargo::rustc-cfg=fuser_mount_impl=\"macos-no-mount\"");
        } else {
            // Mounts with macFUSE's FSKit backend, through its MFMount framework, which is
            // loaded when mounting: nothing to link. The libfuse2 mount implementation is
            // shared with other platforms, but does not call libfuse on macOS
            println!("cargo::rustc-cfg=fuser_mount_impl=\"libfuse2\"");
            println!("cargo::rustc-cfg=fuser_macfuse_fskit");
        }
    } else if cfg!(feature = "libfuse3") {
        configure_libfuse3().unwrap();
    } else if cfg!(feature = "libfuse2") {
        configure_libfuse2().unwrap();
    } else {
        // First try to link with libfuse3
        match configure_libfuse3() {
            Ok(()) => {}
            Err(e3) => {
                // Fallback to libfuse
                match configure_libfuse2() {
                    Ok(()) => {}
                    Err(e2) => {
                        panic!("Failed to configure libfuse3 or libfuse2: {e3}; {e2}");
                    }
                }
            }
        }
    }
}

fn configure_libfuse3() -> Result<(), pkg_config::Error> {
    pkg_config::Config::new()
        .atleast_version("3.0.0")
        .probe("fuse3")?;
    println!("cargo::rustc-cfg=fuser_mount_impl=\"libfuse3\"");
    Ok(())
}

fn configure_libfuse2() -> Result<(), pkg_config::Error> {
    pkg_config::Config::new()
        .atleast_version("2.6.0")
        .probe("fuse")?;
    println!("cargo::rustc-cfg=fuser_mount_impl=\"libfuse2\"");
    Ok(())
}
