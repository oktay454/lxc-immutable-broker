//! Kapsayıcı başına yapılandırma: <config-dir>/<cookie>.conf
//!
//! Biçim:
//!     # yorum
//!     allow = /srv/veeam/ct101
//!     allow = /srv/veeam/ct101-ikinci
//!
//! `cookie` değeri kapsayıcının LXC yapılandırmasındaki `lxc.seccomp.notify.cookie`
//! değeridir. Kapsayıcı kendi LXC yapılandırmasını değiştiremediği için güvenilirdir.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct ContainerConfig {
	/// Ana makine görünümünde, standartlaştırılmış (canonical) izinli dizinler.
	pub allow: Vec<PathBuf>,
}

fn valid_cookie(c: &str) -> bool {
	!c.is_empty() && c.len() <= 128 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') && !c.starts_with('.')
}

pub fn load(dir: &Path, cookie: &str) -> io::Result<ContainerConfig> {
	if !valid_cookie(cookie) {
		return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("geçersiz cookie: {cookie:?}")));
	}
	let path = dir.join(format!("{cookie}.conf"));
	let text = fs::read_to_string(&path)?;
	let mut allow = Vec::new();
	for (no, line) in text.lines().enumerate() {
		let line = line.trim();
		if line.is_empty() || line.starts_with('#') {
			continue;
		}
		let Some((k, v)) = line.split_once('=') else {
			return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}:{}: '=' yok", path.display(), no + 1)));
		};
		match k.trim() {
			"allow" => {
				let p = fs::canonicalize(v.trim())?;
				if p == Path::new("/") {
					return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}:{}: '/' izinli olamaz", path.display(), no + 1)));
				}
				allow.push(p);
			}
			other => {
				return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}:{}: bilinmeyen anahtar {other:?}", path.display(), no + 1)));
			}
		}
	}
	Ok(ContainerConfig { allow })
}
