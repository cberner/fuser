fn main() {
    // Register rustc cfg for switching between mount implementations.
    println!(
        "cargo::rustc-check-cfg=cfg(fuser_mount_impl, values(\"pure-rust\", \"fskit\", \"nfs\"))"
    );

    let target_os =
        std::env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS should be set");

    match target_os.as_str() {
        // Mounts by itself, or through the mount helper of the platform: nothing to link
        "linux" | "android" | "freebsd" | "dragonfly" | "openbsd" | "netbsd" => {
            println!("cargo::rustc-cfg=fuser_mount_impl=\"pure-rust\"");
        }
        "macos" => {
            if cfg!(feature = "experimental-macos-nfs") {
                // Mounts through macOS's own NFS client: nothing to link
                println!("cargo::rustc-cfg=fuser_mount_impl=\"nfs\"");
            } else {
                // Mounts with macFUSE's FSKit backend, through its MFMount framework, which is
                // loaded when mounting: nothing to link
                println!("cargo::rustc-cfg=fuser_mount_impl=\"fskit\"");
            }
        }
        other => panic!("fuser does not support target_os = \"{other}\""),
    }
}
