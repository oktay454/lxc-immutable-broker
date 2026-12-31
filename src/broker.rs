//! Decision logic.
//!
//! The broker only takes over requests that change the immutable / append-only
//! bits. In every other case (unrelated ioctl, unauthorized caller, file outside
//! the permitted area, mixed changes) it answers SECCOMP_USER_NOTIF_FLAG_CONTINUE
//! and the kernel handles the call itself, which for an unprivileged container
//! means EPERM. The broker therefore never grants more than this single case.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use crate::config;
use crate::lxc::{self, ContainerId};
use crate::sys::{self, *};
use crate::t;

pub enum Verdict {
	/// Let the kernel execute the system call.
	Continue,
	/// The broker completed the call; return 0 or -errno.
	Return(i32),
}

/// Per-connection context: one LXC monitor connection serves one container.
pub struct Context {
	pub container: Option<ContainerId>,
	pub config_path: PathBuf,
}

impl Context {
	fn label(&self) -> &str {
		self.container.as_ref().map(|c| c.name.as_str()).unwrap_or("?")
	}
}

pub struct Request {
	pub notif: SeccompNotif,
	pub init_pid: i32,
	pub proc_dir: RawFd,
	pub mem: RawFd,
	pub notify: RawFd,
}

#[derive(Clone, Copy)]
enum Operation {
	Flags,
	Xattr,
}

enum Requested {
	Flags(u32),
	Xattr(FsXattr),
}

enum Skip {
	/// Unrelated request; do not log.
	Quiet,
	/// Relevant but not authorized; log the reason.
	Deny(String),
}

impl From<String> for Skip {
	fn from(reason: String) -> Self {
		Skip::Deny(reason)
	}
}

fn log(ctx: &Context, request: &Request, message: &str) {
	eprintln!("[{}] pid={} {}", ctx.label(), request.notif.pid, message);
}

pub fn decide(request: &Request, ctx: &Context) -> Verdict {
	let data = &request.notif.data;
	let is_ioctl = (data.arch == AUDIT_ARCH_X86_64 && data.nr == NR_IOCTL_X86_64) || (data.arch == AUDIT_ARCH_I386 && data.nr == NR_IOCTL_I386);
	if !is_ioctl {
		return Verdict::Continue;
	}
	let operation = match data.args[1] & 0xffff_ffff {
		FS_IOC_SETFLAGS | FS_IOC32_SETFLAGS => Operation::Flags,
		FS_IOC_FSSETXATTR => Operation::Xattr,
		_ => return Verdict::Continue,
	};
	match handle(request, ctx, operation) {
		Ok(verdict) => verdict,
		Err(Skip::Quiet) => Verdict::Continue,
		Err(Skip::Deny(reason)) => {
			log(ctx, request, &t!("DENIED (left to kernel): {reason}", "REDDEDİLDİ (çekirdeğe bırakıldı): {reason}"));
			Verdict::Continue
		}
	}
}

fn still_valid(request: &Request) -> Result<(), Skip> {
	if sys::notif_id_valid(request.notify, request.notif.id) {
		Ok(())
	} else {
		Err(Skip::Quiet)
	}
}

/// The caller's descriptor could not be obtained: log it, unless the caller is
/// gone or passed an invalid descriptor.
fn unreadable(request: &Request, error: &io::Error) -> Skip {
	if error.raw_os_error() == Some(libc::EBADF) || !sys::notif_id_valid(request.notify, request.notif.id) {
		return Skip::Quiet;
	}
	Skip::Deny(t!("cannot access the caller's file descriptor: {error}", "çağıranın dosya tanıtıcısına erişilemedi: {error}"))
}

fn handle(request: &Request, ctx: &Context, operation: Operation) -> Result<Verdict, Skip> {
	let data = &request.notif.data;

	// 1) Read the requested value from the caller's memory.
	let requested = match operation {
		Operation::Flags => {
			let mut buffer = [0u8; 4];
			sys::read_mem(request.mem, data.args[2], &mut buffer).map_err(|_| Skip::Quiet)?;
			Requested::Flags(u32::from_ne_bytes(buffer))
		}
		Operation::Xattr => {
			let mut buffer = [0u8; std::mem::size_of::<FsXattr>()];
			sys::read_mem(request.mem, data.args[2], &mut buffer).map_err(|_| Skip::Quiet)?;
			Requested::Xattr(sys::read_struct::<FsXattr>(&buffer, 0).unwrap())
		}
	};
	still_valid(request)?;

	// 2) Duplicate the caller's file descriptor (same struct file).
	let status = sys::read_all_at(request.proc_dir, "status").map_err(|e| unreadable(request, &e))?;
	let tgid = parse_tgid(&status).ok_or_else(|| t!("cannot parse process status", "süreç durumu ayrıştırılamadı"))?;
	let pidfd = sys::pidfd_open_thread(request.notif.pid as i32, tgid).map_err(|e| unreadable(request, &e))?;
	still_valid(request)?;
	let target = sys::pidfd_getfd(pidfd.as_raw_fd(), data.args[0] as u32 as i32).map_err(|e| unreadable(request, &e))?;
	if sys::fd_flags(target.as_raw_fd()).map_err(|_| Skip::Quiet)? & libc::O_PATH != 0 {
		return Err(Skip::Quiet);
	}
	let target_stat = sys::fstat(target.as_raw_fd()).map_err(|_| Skip::Quiet)?;
	let kind = target_stat.st_mode & libc::S_IFMT;
	if kind != libc::S_IFREG && kind != libc::S_IFDIR {
		return Err(Skip::Quiet);
	}

	// 3) Do the I/A bits actually change? (unprivileged read)
	if !changes_ia_bits(target.as_raw_fd(), &requested).map_err(|_| Skip::Quiet)? {
		return Err(Skip::Quiet);
	}

	// 4) Is the caller this container's root with CAP_LINUX_IMMUTABLE?
	authorize_caller(request)?;

	// 5) Is the file inside this container's own permitted bind mounts?
	let container = ctx
		.container
		.as_ref()
		.ok_or_else(|| t!("container could not be identified from its LXC monitor", "kapsayıcı LXC izleyicisinden belirlenemedi"))?;
	let broker_config = config::load(&ctx.config_path).map_err(|e| t!("configuration: {e}", "yapılandırma: {e}"))?;
	let roots = broker_config.roots_for(&container.name);
	if roots.is_empty() {
		return Err(t!("no mount_root or allow configured for this container", "bu kapsayıcı için mount_root ya da allow tanımlı değil").into());
	}
	let container_config = container.config_path();
	let sources = lxc::writable_bind_sources(&container_config).map_err(|e| t!("{}: {e}", "{}: {e}", container_config.display()))?;
	let (host_fd, host_path) = reopen_on_host(&target, &target_stat, &sources, &roots)?;
	still_valid(request)?;

	// 6) Apply.
	match apply(host_fd.as_raw_fd(), &requested) {
		Ok(Some(description)) => {
			log(ctx, request, &t!("APPLIED {description} {}", "UYGULANDI {description} {}", host_path.display()));
			Ok(Verdict::Return(0))
		}
		Ok(None) => Err(Skip::Quiet),
		Err(error) => {
			log(ctx, request, &t!("FAILED {}: {error}", "HATA {}: {error}", host_path.display()));
			Ok(Verdict::Return(-sys::errno_of(&error)))
		}
	}
}

fn changes_ia_bits(fd: RawFd, requested: &Requested) -> io::Result<bool> {
	Ok(match requested {
		Requested::Flags(flags) => (sys::get_flags(fd)? ^ flags) & FS_IA_FLAGS != 0,
		Requested::Xattr(xattr) => (sys::get_xattr(fd)?.xflags ^ xattr.xflags) & FS_XFLAG_IA != 0,
	})
}

fn parse_tgid(status: &str) -> Option<i32> {
	status.lines().find_map(|line| line.strip_prefix("Tgid:"))?.trim().parse().ok()
}

fn parse_status(status: &str) -> Option<(u32, u64)> {
	let mut euid = None;
	let mut cap_eff = None;
	for line in status.lines() {
		if let Some(value) = line.strip_prefix("Uid:") {
			euid = value.split_whitespace().nth(1).and_then(|s| s.parse().ok());
		} else if let Some(value) = line.strip_prefix("CapEff:") {
			cap_eff = u64::from_str_radix(value.trim(), 16).ok();
		}
	}
	Some((euid?, cap_eff?))
}

fn authorize_caller(request: &Request) -> Result<(), Skip> {
	let status = sys::read_all_at(request.proc_dir, "status").map_err(|_| Skip::Quiet)?;
	let (euid, cap_eff) = parse_status(&status).ok_or_else(|| t!("cannot parse process status", "süreç durumu ayrıştırılamadı"))?;
	if cap_eff & (1u64 << CAP_LINUX_IMMUTABLE) == 0 {
		return Err(t!("caller lacks CAP_LINUX_IMMUTABLE (euid={euid})", "çağıranda CAP_LINUX_IMMUTABLE yok (euid={euid})").into());
	}

	// The caller must live in the container's own user namespace.
	let caller_ns = sys::fstatat(request.proc_dir, "ns/user").map_err(|_| Skip::Quiet)?.st_ino;
	let init_ns = sys::stat(Path::new(&format!("/proc/{}/ns/user", request.init_pid)))
		.map_err(|e| t!("cannot read container init namespace: {e}", "kapsayıcı init ad alanı okunamadı: {e}"))?
		.st_ino;
	if caller_ns != init_ns {
		return Err(t!("caller is not in the container's user namespace", "çağıran kapsayıcının kullanıcı ad alanında değil").into());
	}

	// Expected euid: container uid 0 as seen from the broker's namespace.
	let own_ns = sys::stat(Path::new("/proc/self/ns/user")).map_err(|e| e.to_string())?.st_ino;
	let root_uid = if own_ns == caller_ns {
		0
	} else {
		let uid_map = sys::read_all_at(request.proc_dir, "uid_map").map_err(|_| Skip::Quiet)?;
		uid_map
			.lines()
			.filter_map(|line| {
				let fields: Vec<u64> = line.split_whitespace().filter_map(|x| x.parse().ok()).collect();
				(fields.len() == 3 && fields[0] == 0).then_some(fields[1] as u32)
			})
			.next()
			.ok_or_else(|| t!("uid_map has no mapping for uid 0", "uid_map içinde uid 0 eşlemesi yok"))?
	};
	if euid != root_uid {
		return Err(t!(
			"caller is not the container root (euid={euid}, expected={root_uid})",
			"çağıran kapsayıcı root'u değil (euid={euid}, beklenen={root_uid})"
		)
		.into());
	}
	still_valid(request)
}

/// True if `path` is inside (or equal to) one of the container's writable bind
/// mount sources and inside (or equal to) one of the eligible roots.
pub fn is_permitted(path: &Path, sources: &[PathBuf], roots: &[PathBuf]) -> bool {
	// For unlinked files the kernel appends " (deleted)" to the path.
	!path.to_string_lossy().ends_with(" (deleted)") && sources.iter().any(|s| path.starts_with(s)) && roots.iter().any(|r| path.starts_with(r))
}

#[cfg(not(feature = "insecure-test"))]
fn overlaps(a: &Path, b: &Path) -> bool {
	a.starts_with(b) || b.starts_with(a)
}

#[cfg(not(feature = "insecure-test"))]
fn reopen_on_host(target: &OwnedFd, target_stat: &libc::stat, sources: &[PathBuf], roots: &[PathBuf]) -> Result<(OwnedFd, PathBuf), Skip> {
	let mut reason = t!("not inside a permitted bind mount", "izinli bir bağlamanın içinde değil");
	for source in sources.iter().filter(|s| roots.iter().any(|r| overlaps(s, r))) {
		let Ok(mount_fd) = sys::open(source, libc::O_RDONLY | libc::O_NONBLOCK) else {
			continue;
		};
		let Ok(mount_stat) = sys::fstat(mount_fd.as_raw_fd()) else {
			continue;
		};
		if mount_stat.st_dev != target_stat.st_dev {
			continue;
		}
		let host_fd = match sys::reopen_by_handle(target.as_raw_fd(), mount_fd.as_raw_fd()) {
			Ok(fd) => fd,
			// ESTALE: the inode is not reachable below this mount.
			Err(error) => {
				reason = format!("open_by_handle_at({}): {error}", source.display());
				continue;
			}
		};
		let host_stat = sys::fstat(host_fd.as_raw_fd()).map_err(|e| e.to_string())?;
		if host_stat.st_dev != target_stat.st_dev || host_stat.st_ino != target_stat.st_ino {
			continue;
		}
		let host_path = sys::fd_path(host_fd.as_raw_fd()).map_err(|e| e.to_string())?;
		if is_permitted(&host_path, sources, roots) {
			return Ok((host_fd, host_path));
		}
		reason = t!("host path {} is outside the permitted area", "ana makine yolu {} izinli alanın dışında", host_path.display());
	}
	Err(t!(
		"file denied (dev={}, ino={}): {reason}",
		"dosya reddedildi (dev={}, ino={}): {reason}",
		target_stat.st_dev,
		target_stat.st_ino
	)
	.into())
}

/// TESTING ONLY: open_by_handle_at is unavailable in an unprivileged test
/// environment, so the (untrusted) path of the target descriptor is used.
/// NEVER build production packages with this feature.
#[cfg(feature = "insecure-test")]
fn reopen_on_host(target: &OwnedFd, target_stat: &libc::stat, sources: &[PathBuf], roots: &[PathBuf]) -> Result<(OwnedFd, PathBuf), Skip> {
	let path = sys::fd_path(target.as_raw_fd()).map_err(|e| e.to_string())?;
	if is_permitted(&path, sources, roots) {
		return Ok((target.try_clone().map_err(|e| e.to_string())?, path));
	}
	Err(t!(
		"file denied (dev={}, ino={}): host path {} is outside the permitted area",
		"dosya reddedildi (dev={}, ino={}): ana makine yolu {} izinli alanın dışında",
		target_stat.st_dev,
		target_stat.st_ino,
		path.display()
	)
	.into())
}

/// Ok(Some(description)): applied. Ok(None): on the host the I/A bits do not change.
fn apply(fd: RawFd, requested: &Requested) -> io::Result<Option<String>> {
	match requested {
		Requested::Flags(wanted) => {
			let current = sys::get_flags(fd)?;
			if (current ^ wanted) & FS_IA_FLAGS == 0 {
				return Ok(None);
			}
			if (current ^ wanted) & !FS_IA_FLAGS != 0 {
				// Other flags change as well: the container can set those itself;
				// mixed requests are not taken over.
				return Err(io::Error::from_raw_os_error(libc::EPERM));
			}
			let new = (current & !FS_IA_FLAGS) | (wanted & FS_IA_FLAGS);
			sys::set_flags(fd, new)?;
			Ok(Some(format!("flags {current:#x} -> {new:#x}")))
		}
		Requested::Xattr(wanted) => {
			let current = sys::get_xattr(fd)?;
			if (current.xflags ^ wanted.xflags) & FS_XFLAG_IA == 0 {
				return Ok(None);
			}
			let other_bits = !(FS_XFLAG_IA | FS_XFLAG_HASATTR);
			// Changing projid/extsize could bypass quotas: never take those over.
			if (current.xflags ^ wanted.xflags) & other_bits != 0
				|| current.extsize != wanted.extsize
				|| current.projid != wanted.projid
				|| current.cowextsize != wanted.cowextsize
			{
				return Err(io::Error::from_raw_os_error(libc::EPERM));
			}
			let mut new = current;
			new.xflags = (current.xflags & !FS_XFLAG_IA) | (wanted.xflags & FS_XFLAG_IA);
			sys::set_xattr(fd, &new)?;
			Ok(Some(format!("xflags {:#x} -> {:#x}", current.xflags, new.xflags)))
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn status_parse() {
		let status = "Name:\tagent\nTgid:\t4242\nPid:\t4243\nUid:\t1000\t100000000\t100000000\t100000000\nCapEff:\t000001ffffffffff\n";
		assert_eq!(parse_status(status), Some((100000000, 0x1ffffffffff)));
		assert_eq!(parse_tgid(status), Some(4242));
	}

	#[test]
	fn permitted_area() {
		let p = PathBuf::from;
		let sources = [p("/srv/backup/ct101"), p("/data/archive/ct101")];
		let roots = [p("/srv/backup")];
		assert!(is_permitted(Path::new("/srv/backup/ct101/a.vbk"), &sources, &roots));
		assert!(is_permitted(Path::new("/srv/backup/ct101"), &sources, &roots));
		// Mounted, but outside every eligible root.
		assert!(!is_permitted(Path::new("/data/archive/ct101/x"), &sources, &roots));
		// Under the root, but not mounted into this container.
		assert!(!is_permitted(Path::new("/srv/backup/ct102/a.vbk"), &sources, &roots));
		assert!(!is_permitted(Path::new("/srv/backup/ct1010/a.vbk"), &sources, &roots));
		assert!(!is_permitted(Path::new("/srv/backup/ct101/x (deleted)"), &sources, &roots));
		// Root narrower than the mount: only the intersection is permitted.
		let narrow = [p("/data/archive/ct101/keep")];
		assert!(is_permitted(Path::new("/data/archive/ct101/keep/f"), &sources, &narrow));
		assert!(!is_permitted(Path::new("/data/archive/ct101/other"), &sources, &narrow));
	}
}
