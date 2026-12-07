//! A FUSE session served over NFS: everything between the session and an NFS client, started
//! and stopped as one.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use log::error;
use parking_lot::Mutex;

use super::fuse::Fuse;
use super::nfs4::Nfs4;
use super::options;
use super::rpc::Server;
use super::rpc::StopHandle;
use super::socket_dir::SocketDir;
use super::transport::Caller;
use super::transport::Transport;
use crate::MountOption;
use crate::SessionACL;
use crate::dev_fuse::DevFuse;

/// A FUSE session's NFS server, on a socket in a directory of its own
#[derive(Debug)]
pub(crate) struct Service {
    fuse: Fuse,
    transport: Arc<Transport>,
    nfs: Arc<Nfs4>,
    socket_dir: SocketDir,
    stop_handle: StopHandle,
    /// The thread the server runs on, until joined
    server: Mutex<Option<JoinHandle<()>>>,
}

impl Service {
    /// Starts serving a session that is yet to run, on a socket made for it. Returns the
    /// device the session is to read its requests from.
    ///
    /// NFS calls are taken from the start, as a client's first come before the session runs.
    /// Their FUSE requests wait behind FUSE_INIT, which is sent first, for the session to
    /// answer when it starts.
    pub(crate) fn start(
        options: &[MountOption],
        // Enforced by the session, which sees each request's caller. The FUSE side follows
        // it where it answers in the filesystem's place
        acl: SessionACL,
    ) -> io::Result<(Arc<DevFuse>, Self)> {
        options::validate(options, acl)?;
        let transport = Arc::new(Transport::default());
        let device = Arc::new(DevFuse::from_transport(transport.clone())?);
        // Whom requests of no NFS caller are from, as the kernel's own are from the mounter
        let mounter = Caller {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let fuse = Fuse::new(transport.clone(), mounter, acl);
        let read_only = options::is_read_only(options);
        let nfs = Nfs4::new(fuse.clone(), read_only, &options::export_name(options));
        let socket_dir = SocketDir::create()?;
        let server = Server::bind(nfs, socket_dir.socket())?;
        let service = Self {
            fuse,
            transport,
            nfs: server.program(),
            socket_dir,
            stop_handle: server.stop_handle(),
            server: Mutex::new(None),
        };
        if let Err(err) = service.spawn(server) {
            // Ends what did start
            service.stop();
            return Err(err);
        }
        Ok((device, service))
    }

    /// Sends FUSE_INIT, and starts the threads that wait for its answer and that serve NFS
    fn spawn(&self, server: Server<Nfs4>) -> io::Result<()> {
        let fuse = self.fuse.clone();
        let init = fuse.start_init().map_err(io::Error::from_raw_os_error)?;
        std::thread::Builder::new()
            .name("fuser-nfs-init".to_string())
            .spawn(move || match fuse.finish_init(&init) {
                Ok(()) => fuse.run_idle_sweep(),
                Err(errno) => error!("FUSE_INIT failed: {}", io::Error::from_raw_os_error(errno)),
            })?;
        let server = std::thread::Builder::new()
            .name("fuser-nfs-server".to_string())
            .spawn(move || server.run())?;
        *self.server.lock() = Some(server);
        Ok(())
    }

    /// The path of the server's socket, for a client to connect to
    pub(crate) fn socket(&self) -> &Path {
        self.socket_dir.socket()
    }

    /// The path of the export, for a client to mount
    pub(crate) fn export_path(&self) -> String {
        self.nfs.export_path()
    }

    /// Ends the session and stops the server, without waiting for either
    pub(crate) fn stop(&self) {
        self.fuse.shutdown();
        self.stop_handle.stop();
    }

    /// Waits for a stopped server to take no more connections. Those it had are ended, and the
    /// calls they were answering fail as the session ends
    pub(crate) fn join(&self) {
        if let Some(server) = self.server.lock().take() {
            let _ = server.join();
        }
    }

    /// How many FUSE requests the session has been sent: more than FUSE_INIT, once NFS calls
    /// come
    pub(crate) fn submitted(&self) -> u64 {
        self.transport.submitted()
    }

    /// Ends the session as `stop` does, but so that it reports an error
    pub(crate) fn fail(&self) {
        self.transport.fail();
        self.stop_handle.stop();
    }
}

#[cfg(test)]
mod test {
    use std::os::unix::net::UnixStream;

    use super::super::rpc::read_record;
    use super::super::rpc::write_record;
    use super::super::test::MemFs;
    use super::super::xdr::Writer;
    use super::*;
    use crate::Config;
    use crate::Session;
    use crate::channel::Channel;

    /// Starts a service, and the session it serves
    fn start() -> (Service, crate::BackgroundSession) {
        let options = [MountOption::FSName("fs".to_string())];
        let (device, service) = Service::start(&options, SessionACL::Owner).unwrap();
        let session = Session::from_channel(
            MemFs::new(Arc::default()),
            Channel::new(device),
            SessionACL::Owner,
            Config::default(),
        )
        .unwrap();
        (service, session.spawn().unwrap())
    }

    /// Calls NFS's NULL procedure over a new connection. Returns the reply
    fn null_call(socket: &Path) -> io::Result<Vec<u8>> {
        let mut call = Vec::new();
        // xid, CALL, RPC version 2, NFS version 4, NULL
        for word in [7, 0, 2, 100003, 4, 0] {
            call.put_u32(word);
        }
        // AUTH_NONE credentials and verifier
        for _ in 0..2 {
            call.put_u32(0);
            call.put_opaque(&[]);
        }
        let mut stream = UnixStream::connect(socket)?;
        write_record(&mut stream, &call)?;
        read_record(&mut stream)
    }

    #[test]
    fn a_session_is_served_until_stopped() {
        let (service, session) = start();
        assert_eq!(service.export_path(), "/fs");
        // xid, REPLY, MSG_ACCEPTED, an AUTH_NONE verifier, SUCCESS
        let mut accepted = Vec::new();
        for word in [7, 1, 0, 0, 0, 0] {
            accepted.put_u32(word);
        }
        assert_eq!(null_call(service.socket()).unwrap(), accepted);
        // FUSE_INIT
        assert!(service.submitted() >= 1);
        service.stop();
        service.join();
        session.join().unwrap();
        assert!(null_call(service.socket()).is_err());
    }

    #[test]
    fn a_failed_service_fails_its_session() {
        let (service, session) = start();
        service.fail();
        service.join();
        assert!(session.join().is_err());
    }
}
