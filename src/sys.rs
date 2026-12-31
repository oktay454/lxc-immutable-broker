//! Kernel interfaces: constants, structures and thin libc wrappers.

use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const FS_IMMUTABLE_FL: u32 = 0x10;
pub const FS_APPEND_FL: u32 = 0x20;
pub const FS_IA_FLAGS: u32 = FS_IMMUTABLE_FL | FS_APPEND_FL;

pub const FS_XFLAG_IMMUTABLE: u32 = 0x8;
pub const FS_XFLAG_APPEND: u32 = 0x10;
pub const FS_XFLAG_HASATTR: u32 = 0x8000_0000;
pub const FS_XFLAG_IA: u32 = FS_XFLAG_IMMUTABLE | FS_XFLAG_APPEND;

pub const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
pub const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
pub const FS_IOC32_SETFLAGS: u64 = 0x4004_6602;
pub const FS_IOC_FSGETXATTR: u64 = 0x801c_581f;
pub const FS_IOC_FSSETXATTR: u64 = 0x401c_5820;

pub const SECCOMP_IOCTL_NOTIF_RECV: u64 = 0xc050_2100;
pub const SECCOMP_IOCTL_NOTIF_SEND: u64 = 0xc018_2101;
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: u64 = 0x4008_2102;
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const NR_IOCTL_X86_64: i32 = 16;
pub const NR_IOCTL_I386: i32 = 54;

pub const CAP_LINUX_IMMUTABLE: u32 = 9;
const MAX_HANDLE_SZ: usize = 128;

/// Linux 6.9+: the pidfd may refer to any thread, not only a thread group leader.
const PIDFD_THREAD: libc::c_int = libc::O_EXCL;
const KCMP_FILES: libc::c_int = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SeccompNotifSizes {
	pub seccomp_notif: u16,
	pub seccomp_notif_resp: u16,
	pub seccomp_data: u16,
}

/// LXC `struct seccomp_notify_proxy_msg` (src/lxc/lxcseccomp.h).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProxyMsgHeader {
	pub reserved: u64,
	pub monitor_pid: i32,
	pub init_pid: i32,
	pub sizes: SeccompNotifSizes,
	pub cookie_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SeccompData {
	pub nr: i32,
	pub arch: u32,
	pub instruction_pointer: u64,
	pub args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SeccompNotif {
	pub id: u64,
	pub pid: u32,
	pub flags: u32,
	pub data: SeccompData,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SeccompNotifResp {
	pub id: u64,
	pub val: i64,
	pub error: i32,
	pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsXattr {
	pub xflags: u32,
	pub extsize: u32,
	pub nextents: u32,
	pub projid: u32,
	pub cowextsize: u32,
	pub pad: [u8; 8],
}

#[repr(C)]
struct FileHandle {
	handle_bytes: u32,
	handle_type: i32,
	f_handle: [u8; MAX_HANDLE_SZ],
}

const _: () = assert!(size_of::<ProxyMsgHeader>() == 32);
const _: () = assert!(size_of::<SeccompNotif>() == 80);
const _: () = assert!(size_of::<SeccompNotifResp>() == 24);
const _: () = assert!(size_of::<FsXattr>() == 28);

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
	if r < 0 {
		Err(io::Error::last_os_error())
	} else {
		Ok(r)
	}
}

fn cvt_long(r: libc::c_long) -> io::Result<libc::c_long> {
	if r < 0 {
		Err(io::Error::last_os_error())
	} else {
		Ok(r)
	}
}

pub fn errno_of(e: &io::Error) -> i32 {
	e.raw_os_error().unwrap_or(libc::EIO)
}

fn cpath(p: &Path) -> io::Result<CString> {
	CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

pub fn open(p: &Path, flags: i32) -> io::Result<OwnedFd> {
	let c = cpath(p)?;
	let fd = cvt(unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) })?;
	Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn openat(dir: RawFd, name: &str, flags: i32) -> io::Result<OwnedFd> {
	let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
	let fd = cvt(unsafe { libc::openat(dir, c.as_ptr(), flags | libc::O_CLOEXEC) })?;
	Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn read_all_at(dir: RawFd, name: &str) -> io::Result<String> {
	use std::io::Read;
	let fd = openat(dir, name, libc::O_RDONLY)?;
	let mut f = std::fs::File::from(fd);
	let mut s = String::new();
	f.read_to_string(&mut s)?;
	Ok(s)
}

pub fn fstat(fd: RawFd) -> io::Result<libc::stat> {
	let mut st: libc::stat = unsafe { zeroed() };
	cvt(unsafe { libc::fstat(fd, &mut st) })?;
	Ok(st)
}

pub fn fstatat(dir: RawFd, name: &str) -> io::Result<libc::stat> {
	let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
	let mut st: libc::stat = unsafe { zeroed() };
	cvt(unsafe { libc::fstatat(dir, c.as_ptr(), &mut st, 0) })?;
	Ok(st)
}

pub fn stat(p: &Path) -> io::Result<libc::stat> {
	let c = cpath(p)?;
	let mut st: libc::stat = unsafe { zeroed() };
	cvt(unsafe { libc::stat(c.as_ptr(), &mut st) })?;
	Ok(st)
}

pub fn fd_flags(fd: RawFd) -> io::Result<i32> {
	cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })
}

pub fn fd_path(fd: RawFd) -> io::Result<PathBuf> {
	std::fs::read_link(format!("/proc/self/fd/{fd}"))
}

/// Reads from the memory of a (container) process through `/proc/<pid>/mem`.
pub fn read_mem(mem: RawFd, addr: u64, out: &mut [u8]) -> io::Result<()> {
	if addr > i64::MAX as u64 {
		return Err(io::Error::from_raw_os_error(libc::EFAULT));
	}
	let n = unsafe { libc::pread64(mem, out.as_mut_ptr().cast(), out.len(), addr as i64) };
	if n < 0 {
		return Err(io::Error::last_os_error());
	}
	if n as usize != out.len() {
		return Err(io::Error::from_raw_os_error(libc::EFAULT));
	}
	Ok(())
}

pub fn notif_id_valid(notify: RawFd, id: u64) -> bool {
	let mut id = id;
	unsafe { libc::ioctl(notify, SECCOMP_IOCTL_NOTIF_ID_VALID as libc::Ioctl, &mut id) == 0 }
}

fn pidfd_open(pid: i32, flags: libc::c_int) -> io::Result<OwnedFd> {
	let fd = cvt_long(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) })?;
	Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Opens a pidfd giving access to the file descriptors of thread `tid` in process
/// `tgid`. A seccomp notification carries a thread id, which plain pidfd_open(2)
/// rejects unless it is the main thread.
pub fn pidfd_open_thread(tid: i32, tgid: i32) -> io::Result<OwnedFd> {
	match pidfd_open(tid, PIDFD_THREAD) {
		Err(e) if e.raw_os_error() == Some(libc::EINVAL) => pidfd_open_leader(tid, tgid),
		result => result,
	}
}

/// Before Linux 6.9: use the main thread, provided both share one descriptor table.
fn pidfd_open_leader(tid: i32, tgid: i32) -> io::Result<OwnedFd> {
	if tid != tgid && cvt_long(unsafe { libc::syscall(libc::SYS_kcmp, tid, tgid, KCMP_FILES, 0, 0) })? != 0 {
		return Err(io::Error::from_raw_os_error(libc::EINVAL));
	}
	pidfd_open(tgid, 0)
}

pub fn pidfd_getfd(pidfd: RawFd, target: i32) -> io::Result<OwnedFd> {
	let fd = cvt_long(unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd, target, 0) })?;
	let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
	// pidfd_getfd already sets FD_CLOEXEC; make sure anyway.
	unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
	Ok(fd)
}

pub fn get_flags(fd: RawFd) -> io::Result<u32> {
	let mut v: libc::c_long = 0;
	cvt(unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as libc::Ioctl, &mut v) })?;
	Ok(v as u32)
}

pub fn set_flags(fd: RawFd, flags: u32) -> io::Result<()> {
	// The kernel reads this ioctl argument as an int.
	let v: libc::c_int = flags as libc::c_int;
	cvt(unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as libc::Ioctl, &v) })?;
	Ok(())
}

pub fn get_xattr(fd: RawFd) -> io::Result<FsXattr> {
	let mut x = FsXattr::default();
	cvt(unsafe { libc::ioctl(fd, FS_IOC_FSGETXATTR as libc::Ioctl, &mut x) })?;
	Ok(x)
}

pub fn set_xattr(fd: RawFd, x: &FsXattr) -> io::Result<()> {
	cvt(unsafe { libc::ioctl(fd, FS_IOC_FSSETXATTR as libc::Ioctl, x) })?;
	Ok(())
}

/// Reopens the same inode through a host-side mount (`mount_fd`).
/// The container's mount namespace is never consulted.
pub fn reopen_by_handle(target: RawFd, mount_fd: RawFd) -> io::Result<OwnedFd> {
	let mut fh = FileHandle {
		handle_bytes: MAX_HANDLE_SZ as u32,
		handle_type: 0,
		f_handle: [0; MAX_HANDLE_SZ],
	};
	let mut mnt_id: libc::c_int = 0;
	let empty = b"\0";
	cvt_long(unsafe {
		libc::syscall(
			libc::SYS_name_to_handle_at,
			target,
			empty.as_ptr(),
			&mut fh as *mut FileHandle,
			&mut mnt_id as *mut libc::c_int,
			libc::AT_EMPTY_PATH,
		)
	})?;
	let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
	let fd = cvt_long(unsafe {
		libc::syscall(libc::SYS_open_by_handle_at, mount_fd, &mut fh as *mut FileHandle, flags)
	})?;
	Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Receives one SOCK_SEQPACKET message together with SCM_RIGHTS file descriptors.
pub fn recv_with_fds(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
	let mut iov = libc::iovec {
		iov_base: buf.as_mut_ptr().cast(),
		iov_len: buf.len(),
	};
	let mut cbuf = [0u64; 32];
	let mut msg: libc::msghdr = unsafe { zeroed() };
	msg.msg_iov = &mut iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf.as_mut_ptr().cast();
	msg.msg_controllen = size_of::<[u64; 32]>() as _;
	let n = loop {
		let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
		if r < 0 {
			let e = io::Error::last_os_error();
			if e.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(e);
		}
		break r as usize;
	};
	let mut fds = Vec::new();
	unsafe {
		let mut c = libc::CMSG_FIRSTHDR(&msg);
		while !c.is_null() {
			if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
				let data = libc::CMSG_DATA(c) as *const libc::c_int;
				let len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
				for i in 0..len / size_of::<libc::c_int>() {
					fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
				}
			}
			c = libc::CMSG_NXTHDR(&msg, c);
		}
	}
	if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
		return Err(io::Error::new(io::ErrorKind::InvalidData, "message truncated"));
	}
	Ok((n, fds))
}

pub fn send_with_fds(sock: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
	let mut iov = libc::iovec {
		iov_base: data.as_ptr() as *mut _,
		iov_len: data.len(),
	};
	let mut cbuf = [0u64; 32];
	let mut msg: libc::msghdr = unsafe { zeroed() };
	msg.msg_iov = &mut iov;
	msg.msg_iovlen = 1;
	if !fds.is_empty() {
		let flen = size_of_val(fds) as u32;
		msg.msg_control = cbuf.as_mut_ptr().cast();
		msg.msg_controllen = unsafe { libc::CMSG_SPACE(flen) } as _;
		unsafe {
			let c = libc::CMSG_FIRSTHDR(&msg);
			(*c).cmsg_level = libc::SOL_SOCKET;
			(*c).cmsg_type = libc::SCM_RIGHTS;
			(*c).cmsg_len = libc::CMSG_LEN(flen) as _;
			std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(c) as *mut RawFd, fds.len());
		}
	}
	let r = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
	if r < 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(r as usize)
}

/// Returns (pid, uid) of the peer process as recorded by the kernel at connect time.
pub fn peer_cred(sock: RawFd) -> io::Result<(i32, u32)> {
	let mut cred: libc::ucred = unsafe { zeroed() };
	let mut len = size_of::<libc::ucred>() as libc::socklen_t;
	cvt(unsafe {
		libc::getsockopt(
			sock,
			libc::SOL_SOCKET,
			libc::SO_PEERCRED,
			(&mut cred as *mut libc::ucred).cast(),
			&mut len,
		)
	})?;
	Ok((cred.pid, cred.uid))
}

pub fn unix_addr(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
	let mut addr: libc::sockaddr_un = unsafe { zeroed() };
	addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
	let b = path.as_os_str().as_bytes();
	if b.len() >= addr.sun_path.len() {
		return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
	}
	for (d, s) in addr.sun_path.iter_mut().zip(b) {
		*d = *s as libc::c_char;
	}
	let len = (size_of::<libc::sa_family_t>() + b.len() + 1) as libc::socklen_t;
	Ok((addr, len))
}

pub fn seqpacket_socket() -> io::Result<OwnedFd> {
	let fd = cvt(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) })?;
	Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn seqpacket_listen(path: &Path) -> io::Result<OwnedFd> {
	let fd = seqpacket_socket()?;
	let (addr, len) = unix_addr(path)?;
	let _ = std::fs::remove_file(path);
	let old = unsafe { libc::umask(0o077) };
	let r = unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) };
	unsafe { libc::umask(old) };
	cvt(r)?;
	cvt(unsafe { libc::listen(fd.as_raw_fd(), 64) })?;
	Ok(fd)
}

pub fn seqpacket_connect(path: &Path) -> io::Result<OwnedFd> {
	let fd = seqpacket_socket()?;
	let (addr, len) = unix_addr(path)?;
	cvt(unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) })?;
	Ok(fd)
}

pub fn accept(listener: RawFd) -> io::Result<OwnedFd> {
	loop {
		let r = unsafe { libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC) };
		if r < 0 {
			let e = io::Error::last_os_error();
			if e.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(e);
		}
		return Ok(unsafe { OwnedFd::from_raw_fd(r) });
	}
}

/// Reads a structure from an unaligned buffer.
pub fn read_struct<T: Copy>(buf: &[u8], off: usize) -> Option<T> {
	if buf.len() < off + size_of::<T>() {
		return None;
	}
	Some(unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<T>()) })
}

pub fn write_struct<T: Copy>(buf: &mut [u8], off: usize, v: &T) {
	assert!(buf.len() >= off + size_of::<T>());
	unsafe { std::ptr::write_unaligned(buf.as_mut_ptr().add(off).cast::<T>(), *v) };
}

#[cfg(test)]
mod tests {
	use super::*;

	fn thread_getfd(unshare: bool, open: fn(i32, i32) -> io::Result<OwnedFd>) -> io::Result<bool> {
		std::thread::spawn(move || {
			if unshare {
				cvt(unsafe { libc::unshare(libc::CLONE_FILES) })?;
			}
			let file = self::open(Path::new("/proc/self/status"), libc::O_RDONLY)?;
			let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
			let pidfd = open(tid, std::process::id() as i32)?;
			let copy = pidfd_getfd(pidfd.as_raw_fd(), file.as_raw_fd())?;
			let (a, b) = (fstat(file.as_raw_fd())?, fstat(copy.as_raw_fd())?);
			Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
		})
		.join()
		.unwrap()
	}

	#[test]
	fn descriptor_of_secondary_thread() {
		assert!(thread_getfd(false, pidfd_open_thread).unwrap());
	}

	#[test]
	fn descriptor_of_secondary_thread_before_6_9() {
		assert!(thread_getfd(false, pidfd_open_leader).unwrap());
		// Separate descriptor tables: refuse instead of picking the wrong file.
		assert_eq!(thread_getfd(true, pidfd_open_leader).unwrap_err().raw_os_error(), Some(libc::EINVAL));
	}
}
