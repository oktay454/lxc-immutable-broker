//! SINAMA ARACI: LXC izleyicisinin seccomp proxy davranışını taklit eder.
//!
//! Kullanım: fake_monitor SOKET COOKIE DOSYA (+i|-i|+a|-a|+A|-A) [setflags|fsxattr]
//!
//! Çocuk süreç seccomp bildirim süzgeci kurar ve DOSYA üzerinde bayrak değiştirir;
//! ana süreç bildirimi LXC ile aynı biçimde aracıya iletir ve yanıtı çekirdeğe verir.

use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;

use lxc_immutable_broker::sys::{self, *};

fn die(msg: &str) -> ! {
	eprintln!("fake_monitor: {msg}: {}", std::io::Error::last_os_error());
	std::process::exit(1);
}

fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
	libc::sock_filter { code, jt, jf, k }
}

fn install_filter() -> RawFd {
	const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
	const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
	const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
	const NOTIF: u32 = 0x7fc0_0000;
	const ALLOW: u32 = 0x7fff_0000;
	let prog = [
		bpf(LD, 0, 0, 4),                                // arch
		bpf(JEQ, 0, 6, AUDIT_ARCH_X86_64),               // değilse ALLOW
		bpf(LD, 0, 0, 0),                                // nr
		bpf(JEQ, 0, 4, NR_IOCTL_X86_64 as u32),          // değilse ALLOW
		bpf(LD, 0, 0, 24),                               // args[1] alt 32 bit
		bpf(JEQ, 1, 0, FS_IOC_SETFLAGS as u32),          //
		bpf(JEQ, 0, 1, FS_IOC_FSSETXATTR as u32),        //
		bpf(RET, 0, 0, NOTIF),
		bpf(RET, 0, 0, ALLOW),
	];
	let fprog = libc::sock_fprog {
		len: prog.len() as u16,
		filter: prog.as_ptr() as *mut _,
	};
	unsafe {
		if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
			die("PR_SET_NO_NEW_PRIVS");
		}
		let fd = libc::syscall(libc::SYS_seccomp, 1 /* SET_MODE_FILTER */, 8 /* NEW_LISTENER */, &fprog);
		if fd < 0 {
			die("seccomp NEW_LISTENER");
		}
		fd as RawFd
	}
}

fn child(sock: RawFd, file: &str, change: &str, mode: &str) -> ! {
	let listener = install_filter();
	sys::send_with_fds(sock, b"L", &[listener]).unwrap_or_else(|_| die("listener gönderilemedi"));
	unsafe { libc::close(listener) };

	let fd = sys::open(Path::new(file), libc::O_RDONLY | libc::O_NONBLOCK).unwrap_or_else(|_| die("dosya açılamadı"));
	let (on, bit_fl, bit_x) = match change {
		"+i" => (true, FS_IMMUTABLE_FL, FS_XFLAG_IMMUTABLE),
		"-i" => (false, FS_IMMUTABLE_FL, FS_XFLAG_IMMUTABLE),
		"+a" => (true, FS_APPEND_FL, FS_XFLAG_APPEND),
		"-a" => (false, FS_APPEND_FL, FS_XFLAG_APPEND),
		"+A" => (true, 0x80, 0x40), // noatime: aracının ilgilenmemesi gereken bayrak
		"-A" => (false, 0x80, 0x40),
		_ => die("bilinmeyen değişiklik"),
	};
	let r = if mode == "fsxattr" {
		let mut x = sys::get_xattr(fd.as_raw_fd()).unwrap_or_else(|_| die("FSGETXATTR"));
		x.xflags = if on { x.xflags | bit_x } else { x.xflags & !bit_x };
		sys::set_xattr(fd.as_raw_fd(), &x)
	} else {
		let f = sys::get_flags(fd.as_raw_fd()).unwrap_or_else(|_| die("GETFLAGS"));
		sys::set_flags(fd.as_raw_fd(), if on { f | bit_fl } else { f & !bit_fl })
	};
	match r {
		Ok(()) => {
			println!("çocuk: {mode} {change} BAŞARILI");
			std::process::exit(0)
		}
		Err(e) => {
			println!("çocuk: {mode} {change} HATA: {e}");
			std::process::exit(3)
		}
	}
}

fn main() {
	let a: Vec<String> = std::env::args().collect();
	if a.len() < 5 {
		eprintln!("Kullanım: fake_monitor SOKET COOKIE DOSYA (+i|-i|+a|-a|+A|-A) [setflags|fsxattr]");
		std::process::exit(2);
	}
	let mode = a.get(5).map(String::as_str).unwrap_or("setflags").to_string();
	let mut sp = [0 as RawFd; 2];
	if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sp.as_mut_ptr()) } != 0 {
		die("socketpair");
	}
	let pid = unsafe { libc::fork() };
	if pid == 0 {
		child(sp[1], &a[3], &a[4], &mode);
	}
	unsafe { libc::close(sp[1]) };

	let mut b = [0u8; 8];
	let (_, mut fds) = sys::recv_with_fds(sp[0], &mut b).unwrap_or_else(|_| die("listener alınamadı"));
	let notify: OwnedFd = fds.pop().unwrap_or_else(|| die("listener yok"));

	let mut sizes = SeccompNotifSizes::default();
	if unsafe { libc::syscall(libc::SYS_seccomp, 3 /* GET_NOTIF_SIZES */, 0, &mut sizes) } != 0 {
		die("GET_NOTIF_SIZES");
	}
	let broker = sys::seqpacket_connect(Path::new(&a[1])).unwrap_or_else(|_| die("aracıya bağlanılamadı"));

	// Çocuk bitene kadar bildirimleri işle (LXC'nin seccomp_notify_handler'ı gibi).
	loop {
		let mut pfd = libc::pollfd { fd: notify.as_raw_fd(), events: libc::POLLIN, revents: 0 };
		let pr = unsafe { libc::poll(&mut pfd, 1, 200) };
		if pr == 0 {
			let mut st = 0;
			if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
				println!("izleyici: çocuk çıkış kodu {}", libc::WEXITSTATUS(st));
				std::process::exit(libc::WEXITSTATUS(st));
			}
			continue;
		}
		if pfd.revents & libc::POLLHUP != 0 {
			let mut st = 0;
			unsafe { libc::waitpid(pid, &mut st, 0) };
			println!("izleyici: çocuk çıkış kodu {}", libc::WEXITSTATUS(st));
			std::process::exit(libc::WEXITSTATUS(st));
		}
		let mut req = vec![0u8; sizes.seccomp_notif as usize];
		if unsafe { libc::ioctl(notify.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV as libc::Ioctl, req.as_mut_ptr()) } != 0 {
			continue;
		}
		let n: SeccompNotif = sys::read_struct(&req, 0).unwrap();
		println!("izleyici: bildirim id={} pid={} cmd={:#x}", n.id, n.pid, n.data.args[1]);
		let proc_dir = sys::open(Path::new(&format!("/proc/{}", n.pid)), libc::O_RDONLY | libc::O_DIRECTORY).unwrap_or_else(|_| die("/proc/pid"));
		let mem = sys::open(Path::new(&format!("/proc/{}/mem", n.pid)), libc::O_RDWR).unwrap_or_else(|_| die("/proc/pid/mem"));
		if !sys::notif_id_valid(notify.as_raw_fd(), n.id) {
			die("id geçersiz");
		}
		let cookie = a[2].as_bytes();
		let hdr = ProxyMsgHeader {
			reserved: 0,
			monitor_pid: unsafe { libc::getpid() },
			init_pid: unsafe { libc::getpid() },
			sizes,
			cookie_len: cookie.len() as u64,
		};
		let hsz = size_of::<ProxyMsgHeader>();
		let base = hsz + sizes.seccomp_notif as usize + sizes.seccomp_notif_resp as usize;
		let mut msg = vec![0u8; base + cookie.len()];
		sys::write_struct(&mut msg, 0, &hdr);
		msg[hsz..hsz + req.len()].copy_from_slice(&req);
		msg[base..].copy_from_slice(cookie);
		sys::send_with_fds(broker.as_raw_fd(), &msg, &[proc_dir.as_raw_fd(), mem.as_raw_fd(), notify.as_raw_fd()]).unwrap_or_else(|_| die("aracıya gönderilemedi"));
		let mut rb = vec![0u8; msg.len()];
		let (rn, _) = sys::recv_with_fds(broker.as_raw_fd(), &mut rb).unwrap_or_else(|_| die("aracıdan yanıt alınamadı"));
		if rn != base {
			eprintln!("izleyici: yanıt boyutu {rn} != {base}");
			std::process::exit(1);
		}
		let resp: SeccompNotifResp = sys::read_struct(&rb, hsz + sizes.seccomp_notif as usize).unwrap();
		println!("izleyici: yanıt error={} flags={}", resp.error, resp.flags);
		let mut rbuf: [u8; 24] = unsafe { zeroed() };
		sys::write_struct(&mut rbuf, 0, &resp);
		if unsafe { libc::ioctl(notify.as_raw_fd(), SECCOMP_IOCTL_NOTIF_SEND as libc::Ioctl, rbuf.as_mut_ptr()) } != 0 {
			eprintln!("izleyici: NOTIF_SEND: {}", std::io::Error::last_os_error());
		}
	}
}
