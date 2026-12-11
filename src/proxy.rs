//! LXC `lxc.seccomp.notify.proxy` protocol (LXC 6.0.x, src/lxc/seccomp.c).
//!
//! LXC monitor -> broker, one SEQPACKET message:
//!     [ProxyMsgHeader][seccomp_notif (sizes.seccomp_notif)][seccomp_notif_resp][cookie]
//!     SCM_RIGHTS: [ /proc/<pid> directory, /proc/<pid>/mem, seccomp notify fd ]
//! Broker -> LXC monitor, same layout without the cookie:
//!     [ProxyMsgHeader][seccomp_notif][seccomp_notif_resp]
//! The monitor passes the returned seccomp_notif_resp to the kernel unchanged
//! (including flags, so SECCOMP_USER_NOTIF_FLAG_CONTINUE works).
//! The cookie is not used: the container is identified from the monitor itself.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::broker::{self, Context, Request, Verdict};
use crate::sys::{self, *};
use crate::t;

const HEADER_SIZE: usize = size_of::<ProxyMsgHeader>();
const BUFFER_SIZE: usize = 64 * 1024;

fn protocol_error(message: String) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Serves one LXC monitor connection until it is closed.
pub fn serve_connection(connection: OwnedFd, ctx: &Context) -> io::Result<()> {
	let mut buffer = vec![0u8; BUFFER_SIZE];
	loop {
		let (length, fds) = sys::recv_with_fds(connection.as_raw_fd(), &mut buffer)?;
		if length == 0 {
			return Ok(());
		}
		let reply_length = process(&mut buffer[..length], fds, ctx)?;
		let sent = sys::send_with_fds(connection.as_raw_fd(), &buffer[..reply_length], &[])?;
		if sent != reply_length {
			return Err(protocol_error(t!("short reply sent", "yanıt eksik gönderildi")));
		}
	}
}

/// Turns the message into the reply in place and returns the reply length.
pub fn process(buffer: &mut [u8], fds: Vec<OwnedFd>, ctx: &Context) -> io::Result<usize> {
	let header: ProxyMsgHeader = sys::read_struct(buffer, 0).ok_or_else(|| protocol_error(t!("header too short", "başlık kısa")))?;
	let notif_size = header.sizes.seccomp_notif as usize;
	let resp_size = header.sizes.seccomp_notif_resp as usize;
	if notif_size < size_of::<SeccompNotif>() || resp_size < size_of::<SeccompNotifResp>() {
		return Err(protocol_error(t!("seccomp structure sizes too small", "seccomp yapı boyutları beklenenden küçük")));
	}
	let base_size = HEADER_SIZE + notif_size + resp_size;
	if buffer.len() != base_size + header.cookie_len as usize {
		return Err(protocol_error(t!("inconsistent message size", "ileti boyutu tutarsız")));
	}
	if fds.len() != 3 {
		return Err(protocol_error(t!("expected 3 file descriptors", "3 dosya tanıtıcısı bekleniyordu")));
	}
	let notif: SeccompNotif = sys::read_struct(buffer, HEADER_SIZE).unwrap();

	let request = Request {
		notif,
		init_pid: header.init_pid,
		proc_dir: fds[0].as_raw_fd(),
		mem: fds[1].as_raw_fd(),
		notify: fds[2].as_raw_fd(),
	};
	let verdict = broker::decide(&request, ctx);
	drop(fds);

	let response = match verdict {
		Verdict::Continue => SeccompNotifResp {
			id: notif.id,
			val: 0,
			error: 0,
			flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
		},
		Verdict::Return(error) => SeccompNotifResp {
			id: notif.id,
			val: 0,
			error,
			flags: 0,
		},
	};
	let mut reply_header = header;
	reply_header.reserved = 0;
	reply_header.cookie_len = 0;
	sys::write_struct(buffer, 0, &reply_header);
	buffer[HEADER_SIZE + notif_size..base_size].fill(0);
	sys::write_struct(buffer, HEADER_SIZE + notif_size, &response);
	Ok(base_size)
}
