//! LXC `lxc.seccomp.notify.proxy` protokolü (LXC 6.0.x, src/lxc/seccomp.c).
//!
//! LXC izleyicisi (monitor) → aracı, tek SEQPACKET iletisi:
//!     [ProxyMsgHeader][seccomp_notif (sizes.seccomp_notif)][seccomp_notif_resp][cookie]
//!     SCM_RIGHTS: [ /proc/<pid> dizini, /proc/<pid>/mem, seccomp bildirim fd ]
//! Aracı → LXC izleyicisi, cookie olmadan aynı düzen:
//!     [ProxyMsgHeader][seccomp_notif][seccomp_notif_resp]
//! İzleyici yanıttaki seccomp_notif_resp'i olduğu gibi çekirdeğe iletir
//! (flags alanı dahil; SECCOMP_USER_NOTIF_FLAG_CONTINUE çalışır).

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use crate::broker::{self, Request, Verdict};
use crate::sys::{self, *};

const HDR: usize = size_of::<ProxyMsgHeader>();
const BUF_SIZE: usize = 64 * 1024;

fn bad(msg: &str) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Bir LXC izleyici bağlantısını kapanana kadar işler.
pub fn serve_connection(conn: OwnedFd, config_dir: &Path) -> io::Result<()> {
	let mut buf = vec![0u8; BUF_SIZE];
	loop {
		let (n, fds) = sys::recv_with_fds(conn.as_raw_fd(), &mut buf)?;
		if n == 0 {
			return Ok(());
		}
		let reply_len = process(&mut buf[..n], fds, config_dir)?;
		let sent = sys::send_with_fds(conn.as_raw_fd(), &buf[..reply_len], &[])?;
		if sent != reply_len {
			return Err(bad("yanıt eksik gönderildi"));
		}
	}
}

/// İletiyi yerinde yanıta dönüştürür; yanıt uzunluğunu döndürür.
pub fn process(buf: &mut [u8], fds: Vec<OwnedFd>, config_dir: &Path) -> io::Result<usize> {
	let hdr: ProxyMsgHeader = sys::read_struct(buf, 0).ok_or_else(|| bad("başlık kısa"))?;
	let sn = hdr.sizes.seccomp_notif as usize;
	let sr = hdr.sizes.seccomp_notif_resp as usize;
	if sn < size_of::<SeccompNotif>() || sr < size_of::<SeccompNotifResp>() {
		return Err(bad("seccomp yapı boyutları beklenenden küçük"));
	}
	let base = HDR + sn + sr;
	if buf.len() != base + hdr.cookie_len as usize {
		return Err(bad("ileti boyutu tutarsız"));
	}
	if fds.len() != 3 {
		return Err(bad("3 dosya tanıtıcısı bekleniyordu"));
	}
	let notif: SeccompNotif = sys::read_struct(buf, HDR).unwrap();
	let cookie = std::str::from_utf8(&buf[base..]).map_err(|_| bad("cookie UTF-8 değil"))?.to_string();

	let req = Request {
		notif,
		init_pid: hdr.init_pid,
		cookie: &cookie,
		proc_dir: fds[0].as_raw_fd(),
		mem: fds[1].as_raw_fd(),
		notify: fds[2].as_raw_fd(),
	};
	let verdict = if cookie.is_empty() {
		// cookie yoksa hangi kapsayıcı olduğunu bilemeyiz: dokunma.
		Verdict::Continue
	} else {
		broker::decide(&req, config_dir)
	};
	drop(fds);

	let resp = match verdict {
		Verdict::Continue => SeccompNotifResp {
			id: notif.id,
			val: 0,
			error: 0,
			flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
		},
		Verdict::Return(err) => SeccompNotifResp {
			id: notif.id,
			val: 0,
			error: err,
			flags: 0,
		},
	};
	let mut out_hdr = hdr;
	out_hdr.reserved = 0;
	out_hdr.cookie_len = 0;
	sys::write_struct(buf, 0, &out_hdr);
	buf[HDR + sn..base].fill(0);
	sys::write_struct(buf, HDR + sn, &resp);
	Ok(base)
}
