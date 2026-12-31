//! TEST TOOL: emulates the seccomp proxy behaviour of an LXC monitor.
//!
//! Usage: fake_monitor SOCKET LXCPATH NAME FILE (+i|-i|+a|-a|+A|-A) [setflags|fsxattr|thread|unshared]
//!
//! "thread" issues the ioctl from a second thread, "unshared" from a second thread
//! that has its own file descriptor table.
//!
//! The tool re-executes itself under the process title "[lxc monitor] LXCPATH NAME",
//! exactly like LXC does, so the broker identifies the container the real way.
//! A child process installs a seccomp notify filter and changes a flag on FILE;
//! the parent forwards the notification to the broker in LXC's format and passes
//! the answer to the kernel.

use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;

use lxc_immutable_broker::sys::{self, *};

const MONITOR_TITLE: &str = "[lxc monitor]";

fn die(message: &str) -> ! {
	eprintln!("fake_monitor: {message}: {}", std::io::Error::last_os_error());
	std::process::exit(1);
}

fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
	libc::sock_filter { code, jt, jf, k }
}

fn install_filter() -> RawFd {
	const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
	const JUMP_EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
	const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
	const USER_NOTIF: u32 = 0x7fc0_0000;
	const ALLOW: u32 = 0x7fff_0000;
	let program = [
		bpf(LOAD, 0, 0, 4),                              // arch
		bpf(JUMP_EQ, 0, 6, AUDIT_ARCH_X86_64),           // otherwise ALLOW
		bpf(LOAD, 0, 0, 0),                              // nr
		bpf(JUMP_EQ, 0, 4, NR_IOCTL_X86_64 as u32),      // otherwise ALLOW
		bpf(LOAD, 0, 0, 24),                             // low 32 bits of args[1]
		bpf(JUMP_EQ, 1, 0, FS_IOC_SETFLAGS as u32),      //
		bpf(JUMP_EQ, 0, 1, FS_IOC_FSSETXATTR as u32),    //
		bpf(RETURN, 0, 0, USER_NOTIF),
		bpf(RETURN, 0, 0, ALLOW),
	];
	let fprog = libc::sock_fprog {
		len: program.len() as u16,
		filter: program.as_ptr() as *mut _,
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

fn run_child(sock: RawFd, file: &str, change: &str, mode: &str) -> ! {
	let listener = install_filter();
	sys::send_with_fds(sock, b"L", &[listener]).unwrap_or_else(|_| die("cannot send listener"));
	unsafe { libc::close(listener) };

	match mode {
		"thread" | "unshared" => {
			let (file, change, mode) = (file.to_string(), change.to_string(), mode.to_string());
			let _ = std::thread::spawn(move || change_flag(&file, &change, &mode)).join();
			die("thread ended")
		}
		_ => change_flag(file, change, mode),
	}
}

fn change_flag(file: &str, change: &str, mode: &str) -> ! {
	if mode == "unshared" && unsafe { libc::unshare(libc::CLONE_FILES) } != 0 {
		die("unshare(CLONE_FILES)");
	}
	let fd = sys::open(Path::new(file), libc::O_RDONLY | libc::O_NONBLOCK).unwrap_or_else(|_| die("cannot open file"));
	let (enable, flag_bit, xflag_bit) = match change {
		"+i" => (true, FS_IMMUTABLE_FL, FS_XFLAG_IMMUTABLE),
		"-i" => (false, FS_IMMUTABLE_FL, FS_XFLAG_IMMUTABLE),
		"+a" => (true, FS_APPEND_FL, FS_XFLAG_APPEND),
		"-a" => (false, FS_APPEND_FL, FS_XFLAG_APPEND),
		"+A" => (true, 0x80, 0x40), // noatime: the broker must ignore it
		"-A" => (false, 0x80, 0x40),
		_ => die("unknown change"),
	};
	let result = if mode == "fsxattr" {
		let mut xattr = sys::get_xattr(fd.as_raw_fd()).unwrap_or_else(|_| die("FSGETXATTR"));
		xattr.xflags = if enable { xattr.xflags | xflag_bit } else { xattr.xflags & !xflag_bit };
		sys::set_xattr(fd.as_raw_fd(), &xattr)
	} else {
		let flags = sys::get_flags(fd.as_raw_fd()).unwrap_or_else(|_| die("GETFLAGS"));
		sys::set_flags(fd.as_raw_fd(), if enable { flags | flag_bit } else { flags & !flag_bit })
	};
	match result {
		Ok(()) => {
			println!("child: {mode} {change} OK");
			std::process::exit(0)
		}
		Err(error) => {
			println!("child: {mode} {change} ERROR: {error}");
			std::process::exit(3)
		}
	}
}

fn exit_with_child(pid: i32, options: i32) -> Option<i32> {
	let mut status = 0;
	if unsafe { libc::waitpid(pid, &mut status, options) } == pid {
		let code = libc::WEXITSTATUS(status);
		println!("monitor: child exit code {code}");
		std::process::exit(code);
	}
	None
}

fn main() {
	let args: Vec<String> = std::env::args().collect();

	// Phase 1: re-execute under the LXC monitor title; pass the rest via environment.
	if !args[0].starts_with(MONITOR_TITLE) {
		if args.len() < 6 {
			eprintln!("Usage: fake_monitor SOCKET LXCPATH NAME FILE (+i|-i|+a|-a|+A|-A) [setflags|fsxattr|thread|unshared]");
			std::process::exit(2);
		}
		let error = std::process::Command::new("/proc/self/exe")
			.arg0(MONITOR_TITLE)
			.args([&args[2], &args[3]])
			.env("FAKE_MONITOR_SOCKET", &args[1])
			.env("FAKE_MONITOR_FILE", &args[4])
			.env("FAKE_MONITOR_CHANGE", &args[5])
			.env("FAKE_MONITOR_MODE", args.get(6).map(String::as_str).unwrap_or("setflags"))
			.exec();
		die(&format!("exec: {error}"));
	}

	let env = |name: &str| std::env::var(name).unwrap_or_else(|_| die(name));
	let socket_path = env("FAKE_MONITOR_SOCKET");
	let file = env("FAKE_MONITOR_FILE");
	let change = env("FAKE_MONITOR_CHANGE");
	let mode = env("FAKE_MONITOR_MODE");

	let mut pair = [0 as RawFd; 2];
	if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) } != 0 {
		die("socketpair");
	}
	let child_pid = unsafe { libc::fork() };
	if child_pid == 0 {
		run_child(pair[1], &file, &change, &mode);
	}
	unsafe { libc::close(pair[1]) };

	let mut byte = [0u8; 8];
	let (_, mut fds) = sys::recv_with_fds(pair[0], &mut byte).unwrap_or_else(|_| die("cannot receive listener"));
	let notify: OwnedFd = fds.pop().unwrap_or_else(|| die("no listener"));

	let mut sizes = SeccompNotifSizes::default();
	if unsafe { libc::syscall(libc::SYS_seccomp, 3 /* GET_NOTIF_SIZES */, 0, &mut sizes) } != 0 {
		die("GET_NOTIF_SIZES");
	}
	let broker = sys::seqpacket_connect(Path::new(&socket_path)).unwrap_or_else(|_| die("cannot connect to broker"));

	// Handle notifications until the child exits (like LXC's seccomp_notify_handler).
	loop {
		let mut poll_fd = libc::pollfd {
			fd: notify.as_raw_fd(),
			events: libc::POLLIN,
			revents: 0,
		};
		if unsafe { libc::poll(&mut poll_fd, 1, 200) } == 0 {
			exit_with_child(child_pid, libc::WNOHANG);
			continue;
		}
		if poll_fd.revents & libc::POLLHUP != 0 {
			exit_with_child(child_pid, 0);
		}
		let mut request = vec![0u8; sizes.seccomp_notif as usize];
		if unsafe { libc::ioctl(notify.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV as libc::Ioctl, request.as_mut_ptr()) } != 0 {
			continue;
		}
		let notif: SeccompNotif = sys::read_struct(&request, 0).unwrap();
		println!("monitor: notification pid={} cmd={:#x}", notif.pid, notif.data.args[1]);
		let proc_dir = sys::open(Path::new(&format!("/proc/{}", notif.pid)), libc::O_RDONLY | libc::O_DIRECTORY).unwrap_or_else(|_| die("/proc/pid"));
		let mem = sys::open(Path::new(&format!("/proc/{}/mem", notif.pid)), libc::O_RDWR).unwrap_or_else(|_| die("/proc/pid/mem"));
		if !sys::notif_id_valid(notify.as_raw_fd(), notif.id) {
			die("notification id no longer valid");
		}
		let header = ProxyMsgHeader {
			reserved: 0,
			monitor_pid: unsafe { libc::getpid() },
			init_pid: unsafe { libc::getpid() },
			sizes,
			cookie_len: 0,
		};
		let header_size = size_of::<ProxyMsgHeader>();
		let base_size = header_size + sizes.seccomp_notif as usize + sizes.seccomp_notif_resp as usize;
		let mut message = vec![0u8; base_size];
		sys::write_struct(&mut message, 0, &header);
		message[header_size..header_size + request.len()].copy_from_slice(&request);
		sys::send_with_fds(broker.as_raw_fd(), &message, &[proc_dir.as_raw_fd(), mem.as_raw_fd(), notify.as_raw_fd()])
			.unwrap_or_else(|_| die("cannot send to broker"));
		let mut reply = vec![0u8; base_size];
		let (reply_size, _) = sys::recv_with_fds(broker.as_raw_fd(), &mut reply).unwrap_or_else(|_| die("no reply from broker"));
		if reply_size != base_size {
			eprintln!("monitor: reply size {reply_size} != {base_size}");
			std::process::exit(1);
		}
		let response: SeccompNotifResp = sys::read_struct(&reply, header_size + sizes.seccomp_notif as usize).unwrap();
		println!("monitor: reply error={} flags={}", response.error, response.flags);
		let mut raw_response = [0u8; size_of::<SeccompNotifResp>()];
		sys::write_struct(&mut raw_response, 0, &response);
		if unsafe { libc::ioctl(notify.as_raw_fd(), SECCOMP_IOCTL_NOTIF_SEND as libc::Ioctl, raw_response.as_mut_ptr()) } != 0 {
			eprintln!("monitor: NOTIF_SEND: {}", std::io::Error::last_os_error());
		}
	}
}
