//! Karar mantığı.
//!
//! İlke: Aracı yalnızca immutable/append-only bitlerinin değiştiği istekleri üstlenir.
//! Başka her durumda (ilgisiz ioctl, yetkisiz çağıran, izin dışı dosya, karma değişiklik)
//! `SECCOMP_USER_NOTIF_FLAG_CONTINUE` döner; çekirdek çağrıyı kendi kurallarıyla işler
//! ve ayrıcalıksız kapsayıcıda bu zaten EPERM demektir. Yani aracı hiçbir zaman
//! çekirdeğin vereceğinden fazla yetki vermez; yalnızca tanımlı durumda "evet" der.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use crate::config;
use crate::sys::{self, *};

pub enum Verdict {
	/// Çağrıyı çekirdeğe bırak.
	Continue,
	/// Çağrıyı aracı tamamladı; 0 ya da -errno döndür.
	Return(i32),
}

pub struct Request<'a> {
	pub notif: SeccompNotif,
	pub init_pid: i32,
	pub cookie: &'a str,
	pub proc_dir: RawFd,
	pub mem: RawFd,
	pub notify: RawFd,
}

#[derive(Clone, Copy)]
enum Op {
	Flags,
	Xattr,
}

enum Requested {
	Flags(u32),
	Xattr(FsXattr),
}

pub fn decide(r: &Request, config_dir: &Path) -> Verdict {
	let d = &r.notif.data;
	let is_ioctl = (d.arch == AUDIT_ARCH_X86_64 && d.nr == NR_IOCTL_X86_64) || (d.arch == AUDIT_ARCH_I386 && d.nr == NR_IOCTL_I386);
	if !is_ioctl {
		return Verdict::Continue;
	}
	let op = match d.args[1] & 0xffff_ffff {
		FS_IOC_SETFLAGS | FS_IOC32_SETFLAGS => Op::Flags,
		FS_IOC_FSSETXATTR => Op::Xattr,
		_ => return Verdict::Continue,
	};
	match handle(r, config_dir, op) {
		Ok(v) => v,
		Err(Skip::Quiet) => Verdict::Continue,
		Err(Skip::Deny(why)) => {
			log(r, &format!("REDDEDİLDİ (çekirdeğe bırakıldı): {why}"));
			Verdict::Continue
		}
	}
}

enum Skip {
	/// İlgisiz istek; günlüğe yazma.
	Quiet,
	/// İlgili ama yetkisiz istek; günlüğe yaz.
	Deny(String),
}

impl From<String> for Skip {
	fn from(s: String) -> Self {
		Skip::Deny(s)
	}
}

fn log(r: &Request, msg: &str) {
	eprintln!("[{}] pid={} {}", r.cookie, r.notif.pid, msg);
}

fn valid(r: &Request) -> Result<(), Skip> {
	if sys::notif_id_valid(r.notify, r.notif.id) {
		Ok(())
	} else {
		Err(Skip::Quiet)
	}
}

fn handle(r: &Request, config_dir: &Path, op: Op) -> Result<Verdict, Skip> {
	let d = &r.notif.data;

	// 1) İstenen değeri çağıranın belleğinden oku.
	let requested = match op {
		Op::Flags => {
			let mut b = [0u8; 4];
			sys::read_mem(r.mem, d.args[2], &mut b).map_err(|_| Skip::Quiet)?;
			Requested::Flags(u32::from_ne_bytes(b))
		}
		Op::Xattr => {
			let mut b = [0u8; std::mem::size_of::<FsXattr>()];
			sys::read_mem(r.mem, d.args[2], &mut b).map_err(|_| Skip::Quiet)?;
			Requested::Xattr(sys::read_struct::<FsXattr>(&b, 0).unwrap())
		}
	};
	valid(r)?;

	// 2) Hedef dosyanın tam kopyasını al (aynı struct file).
	let pidfd = sys::pidfd_open(r.notif.pid as i32).map_err(|_| Skip::Quiet)?;
	valid(r)?;
	let target = sys::pidfd_getfd(pidfd.as_raw_fd(), d.args[0] as u32 as i32).map_err(|_| Skip::Quiet)?;
	if sys::fd_flags(target.as_raw_fd()).map_err(|_| Skip::Quiet)? & libc::O_PATH != 0 {
		return Err(Skip::Quiet);
	}
	let st = sys::fstat(target.as_raw_fd()).map_err(|_| Skip::Quiet)?;
	let kind = st.st_mode & libc::S_IFMT;
	if kind != libc::S_IFREG && kind != libc::S_IFDIR {
		return Err(Skip::Quiet);
	}

	// 3) I/A biti gerçekten değişiyor mu? (ayrıcalık gerektirmeyen okuma)
	if !ia_changes(target.as_raw_fd(), &requested).map_err(|_| Skip::Quiet)? {
		return Err(Skip::Quiet);
	}

	// 4) Çağıran, bu kapsayıcının root'u mu ve CAP_LINUX_IMMUTABLE'a sahip mi?
	authorize_caller(r)?;

	// 5) Dosya izinli dizinin altında mı? Ana makine görünümünde yeniden aç.
	let cfg = config::load(config_dir, r.cookie).map_err(|e| format!("yapılandırma: {e}"))?;
	let (host_fd, host_path) = reopen_on_host(&target, &st, &cfg.allow)?;
	valid(r)?;

	// 6) Uygula.
	match apply(host_fd.as_raw_fd(), &requested) {
		Ok(Some(desc)) => {
			log(r, &format!("UYGULANDI {desc} {}", host_path.display()));
			Ok(Verdict::Return(0))
		}
		Ok(None) => Err(Skip::Quiet),
		Err(e) => {
			log(r, &format!("HATA {}: {e}", host_path.display()));
			Ok(Verdict::Return(-sys::errno_of(&e)))
		}
	}
}

fn ia_changes(fd: RawFd, req: &Requested) -> io::Result<bool> {
	Ok(match req {
		Requested::Flags(f) => (sys::get_flags(fd)? ^ f) & FS_IA_FLAGS != 0,
		Requested::Xattr(x) => (sys::get_xattr(fd)?.xflags ^ x.xflags) & FS_XFLAG_IA != 0,
	})
}

fn parse_status(status: &str) -> Option<(u32, u64)> {
	let mut euid = None;
	let mut capeff = None;
	for line in status.lines() {
		if let Some(v) = line.strip_prefix("Uid:") {
			euid = v.split_whitespace().nth(1).and_then(|s| s.parse().ok());
		} else if let Some(v) = line.strip_prefix("CapEff:") {
			capeff = u64::from_str_radix(v.trim(), 16).ok();
		}
	}
	Some((euid?, capeff?))
}

fn authorize_caller(r: &Request) -> Result<(), Skip> {
	let status = sys::read_all_at(r.proc_dir, "status").map_err(|_| Skip::Quiet)?;
	let (euid, capeff) = parse_status(&status).ok_or("status ayrıştırılamadı".to_string())?;
	if capeff & (1u64 << CAP_LINUX_IMMUTABLE) == 0 {
		return Err(format!("çağıranda CAP_LINUX_IMMUTABLE yok (euid={euid})").into());
	}

	// Çağıran kapsayıcının ana kullanıcı ad alanında (user namespace) olmalı.
	let caller_ns = sys::fstatat(r.proc_dir, "ns/user").map_err(|_| Skip::Quiet)?.st_ino;
	let init_ns = sys::stat(Path::new(&format!("/proc/{}/ns/user", r.init_pid)))
		.map_err(|e| format!("init ad alanı okunamadı: {e}"))?
		.st_ino;
	if caller_ns != init_ns {
		return Err("çağıran kapsayıcının kullanıcı ad alanında değil".to_string().into());
	}

	// Beklenen euid: kapsayıcıdaki uid 0'ın bizim görünümümüzdeki karşılığı.
	let own_ns = sys::stat(Path::new("/proc/self/ns/user")).map_err(|e| format!("{e}"))?.st_ino;
	let root_uid = if own_ns == caller_ns {
		0
	} else {
		let map = sys::read_all_at(r.proc_dir, "uid_map").map_err(|_| Skip::Quiet)?;
		map.lines()
			.filter_map(|l| {
				let f: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
				(f.len() == 3 && f[0] == 0).then_some(f[1] as u32)
			})
			.next()
			.ok_or("uid_map içinde 0 eşlemesi yok".to_string())?
	};
	if euid != root_uid {
		return Err(format!("çağıran kapsayıcı root'u değil (euid={euid}, beklenen={root_uid})").into());
	}
	valid(r)
}

#[cfg(not(feature = "insecure-test"))]
fn reopen_on_host(target: &OwnedFd, st: &libc::stat, allow: &[PathBuf]) -> Result<(OwnedFd, PathBuf), Skip> {
	let mut why = String::from("aygıt eşleşmedi");
	for dir in allow {
		let Ok(dfd) = sys::open(dir, libc::O_RDONLY | libc::O_DIRECTORY) else {
			continue;
		};
		let Ok(dst) = sys::fstat(dfd.as_raw_fd()) else {
			continue;
		};
		if dst.st_dev != st.st_dev {
			continue;
		}
		let hfd = match sys::reopen_by_handle(target.as_raw_fd(), dfd.as_raw_fd()) {
			Ok(f) => f,
			// ESTALE: inode bu bağlama noktasının altından erişilemiyor.
			Err(e) => {
				why = format!("open_by_handle_at({}): {e}", dir.display());
				continue;
			}
		};
		let hst = sys::fstat(hfd.as_raw_fd()).map_err(|e| format!("{e}"))?;
		if hst.st_dev != st.st_dev || hst.st_ino != st.st_ino {
			continue;
		}
		let p = sys::fd_path(hfd.as_raw_fd()).map_err(|e| format!("{e}"))?;
		if path_inside(&p, dir) {
			return Ok((hfd, p));
		}
		why = format!("ana makine yolu {} izinli dizin dışında", p.display());
	}
	Err(format!("dosya izinli dizinlerin dışında (dev={}, ino={}; {why})", st.st_dev, st.st_ino).into())
}

/// SINAMA: Ayrıcalıksız ortamda open_by_handle_at kullanılamadığı için hedef
/// tanıtıcının kendisini ve (güvenilmez) yolunu kullanır. ÜRETİMDE KULLANMAYIN.
#[cfg(feature = "insecure-test")]
fn reopen_on_host(target: &OwnedFd, st: &libc::stat, allow: &[PathBuf]) -> Result<(OwnedFd, PathBuf), Skip> {
	let p = sys::fd_path(target.as_raw_fd()).map_err(|e| format!("{e}"))?;
	for dir in allow {
		if path_inside(&p, dir) {
			return Ok((target.try_clone().map_err(|e| format!("{e}"))?, p));
		}
	}
	Err(format!("dosya izinli dizinlerin dışında (dev={}, ino={})", st.st_dev, st.st_ino).into())
}

fn path_inside(p: &Path, dir: &Path) -> bool {
	// Silinmiş dosyalarda çekirdek yolun sonuna " (deleted)" ekler.
	!p.to_string_lossy().ends_with(" (deleted)") && p != dir && p.starts_with(dir)
}

/// Ok(Some(açıklama)): uygulandı. Ok(None): ana makinede bakınca I/A değişmiyor.
fn apply(fd: RawFd, req: &Requested) -> io::Result<Option<String>> {
	match req {
		Requested::Flags(want) => {
			let cur = sys::get_flags(fd)?;
			if (cur ^ want) & FS_IA_FLAGS == 0 {
				return Ok(None);
			}
			if (cur ^ want) & !FS_IA_FLAGS != 0 {
				// I/A dışındaki bayraklar da değişiyor: kapsayıcı bunları kendisi
				// ayarlayabilir; karma istekleri üstlenmiyoruz.
				return Err(io::Error::from_raw_os_error(libc::EPERM));
			}
			let new = (cur & !FS_IA_FLAGS) | (want & FS_IA_FLAGS);
			sys::set_flags(fd, new)?;
			Ok(Some(format!("flags {cur:#x} -> {new:#x}")))
		}
		Requested::Xattr(want) => {
			let cur = sys::get_xattr(fd)?;
			if (cur.xflags ^ want.xflags) & FS_XFLAG_IA == 0 {
				return Ok(None);
			}
			let other = !(FS_XFLAG_IA | FS_XFLAG_HASATTR);
			// projid, extsize vb. değişikliği kota atlatmaya yol açabilir: asla üstlenme.
			if (cur.xflags ^ want.xflags) & other != 0 || cur.extsize != want.extsize || cur.projid != want.projid || cur.cowextsize != want.cowextsize {
				return Err(io::Error::from_raw_os_error(libc::EPERM));
			}
			let mut new = cur;
			new.xflags = (cur.xflags & !FS_XFLAG_IA) | (want.xflags & FS_XFLAG_IA);
			sys::set_xattr(fd, &new)?;
			Ok(Some(format!("xflags {:#x} -> {:#x}", cur.xflags, new.xflags)))
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn status_parse() {
		let s = "Name:\tveeam\nUid:\t1000\t100000000\t100000000\t100000000\nCapEff:\t000001ffffffffff\n";
		assert_eq!(parse_status(s), Some((100000000, 0x1ffffffffff)));
	}

	#[test]
	fn inside() {
		let d = Path::new("/srv/veeam/ct101");
		assert!(path_inside(Path::new("/srv/veeam/ct101/a/b.vbk"), d));
		assert!(!path_inside(Path::new("/srv/veeam/ct1010/b.vbk"), d));
		assert!(!path_inside(Path::new("/srv/veeam/ct101"), d));
		assert!(!path_inside(Path::new("/srv/veeam/ct101/x (deleted)"), d));
	}
}
