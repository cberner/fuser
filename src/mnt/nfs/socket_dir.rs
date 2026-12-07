//! Where the server listens: a Unix-domain socket in a directory made for it, which only the
//! user running the filesystem can enter. So only that user's processes, root's and the
//! kernel can connect.

use std::fs::DirBuilder;
use std::fs::Permissions;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;

use log::debug;

use super::random;

/// The longest path a socket can be at: macOS's `sockaddr_un` holds 104 bytes, the last of
/// them a NUL
const SOCKET_PATH_MAX: usize = 103;
/// The socket's name in its directory
const SOCKET_NAME: &str = "nfs";
/// Where the directory is made when it cannot be where temporary files go
const FALLBACK_PARENT: &str = "/tmp";

/// A directory of the server's own, which holds its socket. Removed, with the socket, when
/// dropped
#[derive(Debug)]
pub(crate) struct SocketDir {
    dir: PathBuf,
    socket: PathBuf,
}

impl SocketDir {
    /// Makes the directory where temporary files go, or in /tmp if a socket there could not be
    /// mounted from
    pub(crate) fn create() -> io::Result<Self> {
        let parent = std::env::temp_dir();
        Self::create_in(&parent).or_else(|err| {
            debug!("No socket directory in {}: {err}", parent.display());
            Self::create_in(Path::new(FALLBACK_PARENT))
        })
    }

    /// Makes the directory in `parent`, under a name that no one else can have taken: one made
    /// up until it is new
    fn create_in(parent: &Path) -> io::Result<Self> {
        loop {
            let dir = parent.join(format!("fuser-{:016x}", u64::from_be_bytes(random())));
            let socket = dir.join(SOCKET_NAME);
            if !is_mountable(&socket) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the path is not one that mount_nfs takes for a socket",
                ));
            }
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    let socket_dir = Self { dir, socket };
                    // For its owner to use, whatever the umask
                    std::fs::set_permissions(&socket_dir.dir, Permissions::from_mode(0o700))?;
                    return Ok(socket_dir);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    /// The path of the socket, which is for the server to make
    pub(crate) fn socket(&self) -> &Path {
        &self.socket
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Whether `mount_nfs` can be given `socket` as the server to mount from: an absolute path that
/// fits a socket's address, in text, without what ends a server's name there
fn is_mountable(socket: &Path) -> bool {
    socket.is_absolute()
        && socket
            .to_str()
            .is_some_and(|path| path.len() <= SOCKET_PATH_MAX && !path.contains([',', ':']))
}

#[cfg(test)]
mod test {
    use std::os::unix::net::UnixListener;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn the_directory_is_its_owners_alone_until_dropped() {
        let socket_dir = SocketDir::create().unwrap();
        let (dir, socket) = (socket_dir.dir.clone(), socket_dir.socket().to_path_buf());
        assert_eq!(socket.parent(), Some(&*dir));
        assert!(is_mountable(&socket));
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);
        // A socket can be made there, and connected to
        let listener = UnixListener::bind(&socket).unwrap();
        UnixStream::connect(&socket).unwrap();
        drop(listener);
        drop(socket_dir);
        assert!(!socket.exists() && !dir.exists());
    }

    #[test]
    fn each_directory_is_another() {
        let (first, second) = (SocketDir::create().unwrap(), SocketDir::create().unwrap());
        assert_ne!(first.socket(), second.socket());
    }

    #[test]
    fn a_directory_is_made_only_where_its_socket_can_be_mounted_from() {
        let parent = tempfile::tempdir().unwrap();
        // What ends a server's name in mount_nfs's arguments
        for name in ["a,b", "a:b"] {
            let unusable = parent.path().join(name);
            std::fs::create_dir(&unusable).unwrap();
            assert!(SocketDir::create_in(&unusable).is_err());
            assert_eq!(std::fs::read_dir(&unusable).unwrap().count(), 0);
        }
        // Longer than a socket's address holds
        let long = parent.path().join("x".repeat(SOCKET_PATH_MAX));
        std::fs::create_dir(&long).unwrap();
        assert!(SocketDir::create_in(&long).is_err());
        assert!(SocketDir::create_in(Path::new("relative")).is_err());
        assert!(SocketDir::create_in(parent.path()).is_ok());
    }
}
