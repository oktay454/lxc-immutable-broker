//! lxc-immutable-broker: LXC seccomp notify proxy hizmeti.

use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use lxc_immutable_broker::{proxy, sys};

const DEFAULT_SOCKET: &str = "/run/lxc-immutable-broker/broker.sock";
const DEFAULT_CONFIG_DIR: &str = "/etc/lxc-immutable-broker";

fn usage() -> ExitCode {
	eprintln!("Kullanım: lxc-immutable-broker [--socket YOL] [--config-dir DİZİN]");
	ExitCode::from(2)
}

fn main() -> ExitCode {
	let mut socket = PathBuf::from(DEFAULT_SOCKET);
	let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
	let mut args = std::env::args().skip(1);
	while let Some(a) = args.next() {
		match a.as_str() {
			"--socket" => match args.next() {
				Some(v) => socket = v.into(),
				None => return usage(),
			},
			"--config-dir" => match args.next() {
				Some(v) => config_dir = v.into(),
				None => return usage(),
			},
			_ => return usage(),
		}
	}

	if cfg!(feature = "insecure-test") {
		eprintln!("UYARI: insecure-test özelliğiyle derlendi; ÜRETİMDE KULLANMAYIN.");
	}

	let listener = match sys::seqpacket_listen(&socket) {
		Ok(l) => l,
		Err(e) => {
			eprintln!("{} dinlenemedi: {e}", socket.display());
			return ExitCode::FAILURE;
		}
	};
	eprintln!("dinleniyor: {}", socket.display());
	let config_dir = Arc::new(config_dir);

	loop {
		let conn = match sys::accept(listener.as_raw_fd()) {
			Ok(c) => c,
			Err(e) => {
				eprintln!("accept: {e}");
				continue;
			}
		};
		// Yalnızca ana makine root'u (LXC izleyicisi) bağlanabilir.
		match sys::peer_uid(conn.as_raw_fd()) {
			Ok(0) => {}
			Ok(uid) => {
				eprintln!("root olmayan bağlantı reddedildi (uid={uid})");
				continue;
			}
			Err(e) => {
				eprintln!("SO_PEERCRED: {e}");
				continue;
			}
		}
		let cd = Arc::clone(&config_dir);
		std::thread::spawn(move || {
			if let Err(e) = proxy::serve_connection(conn, &cd) {
				eprintln!("bağlantı kapandı: {e}");
			}
		});
	}
}
