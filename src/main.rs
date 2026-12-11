//! lxc-immutable-broker service: LXC seccomp notify proxy.

use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use lxc_immutable_broker::broker::Context;
use lxc_immutable_broker::{config, lxc, proxy, sys, t};

const DEFAULT_SOCKET: &str = "/run/lxc-immutable-broker/broker.sock";

fn usage() -> String {
	t!(
		"Usage: lxc-immutable-broker [--socket PATH] [--config FILE]\n\n  --socket PATH   listening socket (default: {DEFAULT_SOCKET})\n  --config FILE   configuration file (default: {})\n  --help          show this help\n  --version       show the version",
		"Kullanım: lxc-immutable-broker [--socket YOL] [--config DOSYA]\n\n  --socket YOL    dinlenecek soket (varsayılan: {DEFAULT_SOCKET})\n  --config DOSYA  yapılandırma dosyası (varsayılan: {})\n  --help          bu yardımı göster\n  --version       sürümü göster",
		config::DEFAULT_CONFIG_PATH
	)
}

fn main() -> ExitCode {
	let mut socket_path = PathBuf::from(DEFAULT_SOCKET);
	let mut config_path = PathBuf::from(config::DEFAULT_CONFIG_PATH);
	let mut args = std::env::args().skip(1);
	while let Some(arg) = args.next() {
		let value = match arg.as_str() {
			"--help" | "-h" => {
				println!("{}", usage());
				return ExitCode::SUCCESS;
			}
			"--version" => {
				println!("lxc-immutable-broker {}", env!("CARGO_PKG_VERSION"));
				return ExitCode::SUCCESS;
			}
			"--socket" | "--config" => args.next(),
			_ => None,
		};
		match (arg.as_str(), value) {
			("--socket", Some(v)) => socket_path = v.into(),
			("--config", Some(v)) => config_path = v.into(),
			_ => {
				eprintln!("{}", usage());
				return ExitCode::from(2);
			}
		}
	}

	if cfg!(feature = "insecure-test") {
		eprintln!("{}", t!("WARNING: built with the insecure-test feature; DO NOT USE IN PRODUCTION.", "UYARI: insecure-test özelliğiyle derlendi; ÜRETİMDE KULLANMAYIN."));
	}

	// Validate the configuration at start-up so mistakes show up early.
	// It is re-read for every request, so changes need no restart.
	if let Err(error) = config::load(&config_path) {
		eprintln!("{}", t!("configuration error: {error}", "yapılandırma hatası: {error}"));
	}

	let listener = match sys::seqpacket_listen(&socket_path) {
		Ok(listener) => listener,
		Err(error) => {
			eprintln!("{}", t!("cannot listen on {}: {error}", "{} dinlenemedi: {error}", socket_path.display()));
			return ExitCode::FAILURE;
		}
	};
	eprintln!("{}", t!("listening on {}", "dinleniyor: {}", socket_path.display()));
	let config_path = Arc::new(config_path);

	loop {
		let connection = match sys::accept(listener.as_raw_fd()) {
			Ok(connection) => connection,
			Err(error) => {
				eprintln!("accept: {error}");
				continue;
			}
		};
		// Only host root (the LXC monitor) may connect.
		let (peer_pid, peer_uid) = match sys::peer_cred(connection.as_raw_fd()) {
			Ok(cred) => cred,
			Err(error) => {
				eprintln!("SO_PEERCRED: {error}");
				continue;
			}
		};
		if peer_uid != 0 {
			eprintln!("{}", t!("rejected non-root connection (uid={peer_uid})", "root olmayan bağlantı reddedildi (uid={peer_uid})"));
			continue;
		}
		// The connection is kept even if identification fails: dropping it would
		// prevent the container from starting. Its requests are then left to the kernel.
		let container = match lxc::identify_monitor(peer_pid) {
			Ok(id) => {
				eprintln!("{}", t!("[{}] connected (monitor pid={peer_pid}, config={})", "[{}] bağlandı (izleyici pid={peer_pid}, yapılandırma={})", id.name, id.config_path().display()));
				Some(id)
			}
			Err(error) => {
				eprintln!("{}", t!("[?] unidentified connection (pid={peer_pid}): {error}", "[?] tanımlanamayan bağlantı (pid={peer_pid}): {error}"));
				None
			}
		};
		let ctx = Context {
			container,
			config_path: config_path.as_ref().clone(),
		};
		std::thread::spawn(move || {
			if let Err(error) = proxy::serve_connection(connection, &ctx) {
				eprintln!("{}", t!("[{}] connection closed: {error}", "[{}] bağlantı kapandı: {error}", ctx.container.as_ref().map(|c| c.name.as_str()).unwrap_or("?")));
			}
		});
	}
}
