# The experimental macOS NFS backend

With the `experimental-macos-nfs` feature, fuser mounts a filesystem on macOS without macFUSE. It
needs macOS 27 or later. Filesystems use the same API as with FUSE.

This page says what a filesystem, and the users of its mount, can count on, and where that differs
from a FUSE mount. How the backend is built is described in the source, from `src/mnt/nfs/mod.rs`
on.

- [How it works](#how-it-works)
- [Who can reach the server](#who-can-reach-the-server)
- [What reaches the filesystem](#what-reaches-the-filesystem)
- [What the client caches](#what-the-client-caches)
- [Waiting, signals and interrupts](#waiting-signals-and-interrupts)
- [When macOS drops the mount](#when-macos-drops-the-mount)
- [When the process goes without unmounting](#when-the-process-goes-without-unmounting)
- [Mount options](#mount-options)
- [Owner and group 0](#owner-and-group-0)

## How it works

The process serves the filesystem over NFSv4.1 itself, on a Unix-domain socket, and has macOS's own
`mount_nfs` mount that. The kernel's NFS client speaks NFS to the process. Within the process, each
NFS operation is answered with FUSE requests, so the `Session` and its `Filesystem` run as they
always do.

## Who can reach the server

The socket is in a directory made for it, which only the user running the filesystem can enter. So
only that user's processes, root's and the kernel, whose NFS client the server is for, can connect:
no other user can reach the server, or take its place. Whoever does connect is served as a client,
and believed about whom it acts for, as the kernel is. That gives a process nothing that its user,
who runs the filesystem, lacks.

## What reaches the filesystem

### Callers and permissions

- A request carries the uid and gid of the user who made the call, so the filesystem checks
  permissions against that user. Supplementary groups are lost: a FUSE request names one group.
- The client asks `access` before it lets a user open a file or search a directory, which reaches
  the filesystem as `FUSE_ACCESS`. A filesystem that admits other users should answer it.
- Nothing checks file modes but the filesystem. So `MountOption::DefaultPermissions` is ignored,
  and refused together with `SessionACL::All`: a filesystem that admits other users checks them
  itself.

### What the kernel would check

What the kernel checks before it asks a FUSE filesystem, the backend checks in its place:

- The entries of a sticky directory are kept from other users. A directory seen with the bit is
  asked for its attributes before a user who is neither root nor the entry's owner removes or
  renames one.
- No directory is moved below itself.
- Nothing more is asked of the entries of a directory once it is removed through the mount, by
  `rmdir` or by a `rename` over it. Its handle is then stale.
- A node is not linked once the filesystem answers that it is a directory, or has no links.

### The order of requests

The backend locks a node as the kernel locks its inode. The client may send requests without
waiting for each other, but these reach the filesystem one at a time:

- a file's writes, syncs, changes of attributes, renames, links and removals;
- a directory's `readdir`s, and changes of its entries or attributes.

What was checked of an entry thus still holds when the filesystem is asked to change it.

A request that the client sends again, as after it reconnects, is answered with the reply kept of
it, and does not reach the filesystem twice.

A filesystem that orders these itself asks at INIT for `InitFlags::FUSE_NODE_RWLOCK`, as with
macFUSE. All but changes of entries then reach it as they come. Changes of entries are still
ordered on their directories, and on a directory they rename or remove.

### Names that differ only in case

A filesystem whose names match whatever their case, as a passthrough's over a default APFS volume
do, asks at INIT for `InitFlags::FUSE_CASE_INSENSITIVE`, as with macFUSE. The client is then told
that the filesystem is case-insensitive. A rename between two names of one node, as one that changes
only the case of a name, then reaches the filesystem as it does from macOS's kernel, which leaves
the filesystem to tell that from a rename between hard links.

Any other filesystem is presented as case-sensitive, and such a rename does nothing, as POSIX has
it.

### Opening and closing files

- An open and its close reach the filesystem as `open` and `release`.
- macOS's client sends the opens of a file by one user's processes as one NFS open, which ends once
  the last of them is closed. So the filesystem may see fewer opens than there were calls to
  open(2). The file is opened again only for access that none of the open's handles has, and then
  for just that access, as open(2) asks. The client asks to read as well when it opens a file to
  write, and to write alone if that is refused.
- Reads and writes go through a handle that can do them. Once the filesystem answers that the node
  is not a regular file, they fail.
- `fsync` reaches the filesystem when the client commits, which NFS clients also do on `close`.
- What `flush` fails with is logged, and does not reach `close`: the macOS client loses count of a
  file's opens when closing one fails. `write` and `fsync` are where to report that data was not
  written.
- What is still open when the session ends, as at an unmount, is released before `destroy`. So is
  what a request is opening or using just then, but only once the filesystem has answered that
  request, which the session waits for. It waits no longer once ten seconds pass with such a
  request or a `flush` unanswered and nothing else to do: what the request opens or uses is then
  not released.

### Locks

- Byte-range locks reach the filesystem as `getlk` and `setlk`. For a filesystem that has neither,
  the backend keeps them itself.
- A lock goes through a handle open for reading or writing, as the lock is. Where the open has none
  such, it goes through the handle opened last: macOS sends flock(LOCK_EX) on a file open only to
  read as a write lock.

### Listing directories

NFS has no open of a directory. A listing still reaches the filesystem through one `opendir`, as
through the kernel, however many requests the client reads it with. Its handle is kept between
them, and past the listing's end too: the client reads a listing again, from where its application
has got to, once it drops what it cached of it. The handle is released once one of these happens:

- a newer listing of the directory is kept in its place;
- the directory is removed;
- the client has not read through it for a minute;
- 64 others that the client read through more recently are kept.

Two things follow for `readdir` offsets.

- They should hold from one open to the next, as for any NFS export. A listing whose handle is no
  longer kept, or that another user reads on, is read through a new open, from where the client got
  to. So is a listing that a walk last read before listing 64 other directories, not counting those
  it removed.
- Through one open, the client may ask again from offsets answered before the last `readdir` reply,
  as an application that seeks may through the kernel. It does so after the listing's end, as above,
  and where the reply to its request ends before the last `readdir` reply read for it does, as
  when entries take long to look up. A directory handle that can only read on fails there.

### Removing open files

A file removed while open stays open until its handle is released. Removing an open file, or
renaming another over it, reaches the filesystem as `unlink` or `rename`, as from the kernel. As
under FUSE, the filesystem is to keep an unlinked file for the handles that have it open until they
are released.

There is one exception: a file open only to users other than the one removing or replacing it, as
`SessionACL::All` and `RootAndOwner` allow. The client looks only at the remover's opens, so it
renames such a file to a hidden `.nfs.<number>.<number>` first, and removes it by that name once it
is closed. It does the same between one user's processes with
`vfs.generic.nfs.client.split_open_owner` set. The directory cannot be removed meanwhile. The file
is left behind if the mount is unmounted by force first, as one in use is when its session ends.

### Node ids

Node ids are never forgotten: NFS has no counterpart to `FUSE_FORGET`. A filesystem may still give
a removed node's id to a new node, as one that frees ids as it removes nodes does.

- The id is taken for a node of the type that the filesystem answered to the request sent last, as
  the kernel takes it.
- A removed directory's id is taken for a new directory once an entry of it is answered to a request
  sent since, or, before its removal is answered, once one is found in another directory. No
  listing of the removed directory is read on for the new one.
- A file handle is only a node id, without its generation. A client that still holds the removed
  node's handle reaches the new node.

The id of a file removed while open needs more care. The filesystem is to free it with the file, as
FUSE's lookup counts have it, not at the unlink, and then to give it to a regular file alone.
macOS's client keeps the removed file's node under its handle while the file is open, and after its
last close until it reclaims the vnode. The server finds an open by its node and owner. So:

- A regular file given the id while a handle of the removed file is open is taken for that file.
  Opened by the same user, it joins the removed file's open, and is read and written through that
  handle: what is written to it is lost when the file is closed.
- A directory, symlink or special file given the id, even after the last close, is made, but fails
  with ESTALE, as does every lookup of it, until the vnode is reclaimed.

### What NFS does not carry

- No supplementary groups, as above.
- No extended attributes.
- Of notifications, only what they invalidate: see below.

## What the client caches

The client is an NFS client, which caches by its own rules.

- Attributes are cached for a second (`actimeo=1`), whatever the filesystem's replies say they are
  good for.
  `MountOption::CUSTOM("actimeo=0")` turns that off, for a filesystem that changes behind the
  client's back. Names that are missing are not cached.
- Data and directory listings are cached until the size or a time of the file or directory changes.
  As with FUSE, an open answered without `FOPEN_KEEP_CACHE` drops what was cached of the file's
  data. `FOPEN_DIRECT_IO` does not keep the client from caching, though, and a file reads only as
  far as the size in its attributes.
- A notification that invalidates a file, or an entry of a directory, has the client drop what it
  cached of the file or directory once it next asks for attributes: within a second, rather than at
  once. Data stored with `Notifier::store` is not cached: the file is invalidated instead.
- The bridge remembers 65,536 files whose cached data an open or a notification had the client
  drop. One more has the client drop what it cached of every file's data.

## Waiting, signals and interrupts

The mount is hard and interruptible, as a FUSE mount is.

- A request waits for the filesystem however long it takes, unless macOS drops the mount, as
  [below](#when-macos-drops-the-mount).
- A request whose caller gets a termination signal (SIGINT, SIGTERM, SIGHUP, SIGQUIT or SIGKILL)
  fails with EINTR within a moment.
- Opening, closing, locking and unlocking a file are not interrupted. The client sends these so that
  no signal ends them, and they wait for the filesystem whatever the signal, as a request that a
  FUSE filesystem has read does.
- Only `statfs`, which the client asks with a timeout of its own, fails with ETIMEDOUT after some
  seconds.
- A request that takes the filesystem some seconds, while nothing else is answered, has macOS report
  the server as not responding, as for any hard NFS mount. That may bring up the system's alert
  offering to disconnect it.
- While macOS reports the server as not responding, the client takes the attributes and access
  rights it cached as current, however old. It does so on a mount with a dead timeout, as this one
  has unless given `deadtimeout=0`, and on a Mac that macOS takes for a mobile one, as one with a
  battery (`nfs.client.is_mobile` in nfs.conf). Elsewhere, a `stat` waits for the filesystem like
  any other call.

### What an interrupt does

An interrupted call ends for its caller, but the client may still wait for the filesystem's answer:
it finishes an interrupted read itself, and closing the file waits for that.

When the client gives up on a request, and sends another in its place, the session is sent
`FUSE_INTERRUPT` for the request it is running, as by the kernel. That reaches
`Filesystem::interrupt()` as with FUSE: only once the session has read that request, and not once
it has answered it. Then:

- The call that was given up on begins no more of its operations. One that it has begun finishes,
  with the requests that undo a change, and a file it opened is closed again, as the client never
  learns of the open.
- The requests that it sends from then on are interrupted likewise, as the kernel interrupts those
  made while a signal is pending.
- No request that drops a lock, or flushes or releases a file, is interrupted: the filesystem gets
  those whole.
- A request waiting for a node that another has locked, or for its turn to move an entry to another
  directory, stops waiting, and fails.

The server learns that a request was given up on only from the next request that the client sends in
its place. It acts on that as soon as it reads it, even while every thread is taken. A request given
up on while it waits its turn is then not run at all. Until then, it runs when its turn comes, as
one already begun finishes.

### When the filesystem holds requests up

No more than 16 requests run at once, those that wait for another among them. Should the filesystem
hold up that many, or one that the others wait for, the mount stalls until it answers, or until the
client gives up on those waiting. A request that the client sends again while the filesystem holds
it takes one more of the 16 until it is answered, however often it is sent.

The client can still renew its lease meanwhile, which is answered apart, so that it does not take
the server for gone. But the client may have 32 requests outstanding, and can renew only while it
has fewer. Should the filesystem hold up 16 while the client has 16 more waiting their turn, as one
large copy can, nothing is answered. Then:

- requests that wait for one of those 32 to be answered fail after about 200 seconds;
- the client's recovery from the failed renewal loses the opens that hold byte-range locks or deny
  others access, as the server grants no time to reclaim them in;
- after five minutes of it, macOS drops the mount, as below.

## When macOS drops the mount

macOS drops the mount once nothing has been answered for as long as the dead timeout, which is five
minutes, with or without `MountOption::AutoUnmount`. That happens:

- to the mount of a process that has gone, about five minutes after the mount is next used;
- to the mount of a live process that answers nothing for that long, as one stopped in a debugger,
  or one whose filesystem holds up every request, as above.

It drops the mount as `umount -f` would:

- calls to the mount fail;
- what applications wrote there, but the client had not yet sent to the filesystem, is lost, though
  write(2) succeeded;
- the mount goes, and the session ends with it.

`MountOption::CUSTOM("deadtimeout=<seconds>")` changes how long macOS waits. With `deadtimeout=0`,
macOS never drops the mount: its calls wait however long the filesystem takes, and the mount of a
process that has gone stays until `umount -f`, or until the watcher below unmounts it.

## When the process goes without unmounting

Should the process die without unmounting, the mount stays, with nothing to answer it, and so does
the socket's directory. Once the mount is next used, macOS reports the server as not responding, and
drops the mount about five minutes later. Until then, or until `umount -f`:

- Calls to the mount wait. A termination signal interrupts most of them, but not those that open,
  close or lock a file.
- A process killed while it has a file open there thus cannot finish exiting.
- Unmounting a filesystem mounted over it may wait too, as macOS first asks the mount about the
  directory that one covers.

### `MountOption::AutoUnmount`

`MountOption::AutoUnmount` is recommended. The process then forks a watcher, without exec, which
unmounts the mount by force as the process exits, however it does: the watcher waits for a pipe that
only the process holds to close, which the kernel does as the process exits. It ignores the signals
that end a job.

What it does not do:

- It leaves a filesystem mounted over the mount alone, and unmounts the mount once that has gone.
  One mounted over it just as the watcher unmounts the mount is unmounted in its place. The watcher
  asks nothing of any filesystem to find this out, so a mount inside the dead one, or one with
  `deadtimeout=0`, holds nothing up.
- It cannot end an exit that waits on the mount itself. The kernel closes a process's descriptors
  from the highest down, and the pipe is kept as high as the process's limit on them allows, up to
  1023, above the files the process opens. So a file open on the mount is closed after the pipe, and
  that close, which waits on the mount, ends once the watcher has unmounted it. But an exit with a
  thread inside an open, close or lock on the mount, or with a file open there above the pipe, ends
  only when macOS drops the mount, or with `umount -f`. With `deadtimeout=0` it hangs until
  `umount -f`.
- Should the watcher be killed first, the mount stays as it would without the option.
- A child that the process forks without exec holds the pipe too, and so keeps the mount until the
  child ends.

What it costs: as any process forked without exec, the watcher keeps the pages of memory that the
process had as it mounted, as the process changes them. Files that the process had mapped into
memory as it mounted stay in use until the mount goes.

## Mount options

`MountOption::CUSTOM` values are passed to `mount_nfs`, after the backend's own options, so that
one given so replaces the backend's. `deadtimeout=<seconds>` and `actimeo=0` are described above.
Two kinds are not passed on as they are: `ro` and `rdonly` make the mount read-only as
`MountOption::RO` does, and an option that names an NFS version other than 4.1 is ignored, as the
server answers NFSv4.1 only.

## Owner and group 0

macOS's client cannot give a file the owner or group 0 while it maps ids through its identity
service, which is the default (`vfs.generic.nfs.client.idmap_ctrl` 1): `chown` to root fails with
ENOSPC, "No space left on device", before any request is made.
`sudo sysctl vfs.generic.nfs.client.idmap_ctrl=0` has the client map ids itself. It then sends
"root" and "wheel", which the server looks up.
