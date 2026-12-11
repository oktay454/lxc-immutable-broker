//! Broker configuration file (default: /etc/lxc-immutable-broker/broker.conf).
//!
//! ```text
//! # Global: bind mount sources below these host directories are eligible.
//! mount_root = /srv/backup
//!
//! # Per container (LXC container name): additional eligible host directories.
//! [backup01]
//! allow = /data/archive
//! ```
//!
//! A file is permitted only if its host path is inside one of the container's
//! own writable bind mount sources AND inside one of the eligible directories
//! (`mount_root` entries plus that container's `allow` entries).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::lxc;
use crate::t;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/lxc-immutable-broker/broker.conf";

#[derive(Debug, Default)]
pub struct BrokerConfig {
	pub mount_roots: Vec<PathBuf>,
	pub container_allows: HashMap<String, Vec<PathBuf>>,
}

impl BrokerConfig {
	/// Eligible host directories for the given container.
	pub fn roots_for(&self, container: &str) -> Vec<PathBuf> {
		let mut roots = self.mount_roots.clone();
		if let Some(extra) = self.container_allows.get(container) {
			roots.extend(extra.iter().cloned());
		}
		roots
	}
}

/// Loads the configuration. A missing file yields an empty configuration,
/// in which case nothing is permitted.
pub fn load(path: &Path) -> io::Result<BrokerConfig> {
	match fs::read_to_string(path) {
		Ok(text) => parse(&text, path),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BrokerConfig::default()),
		Err(error) => Err(error),
	}
}

fn invalid(origin: &Path, line_no: usize, message: String) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, format!("{}:{}: {message}", origin.display(), line_no))
}

fn host_path(value: &str) -> Option<PathBuf> {
	if !value.starts_with('/') {
		return None;
	}
	// Resolve symlinks so that comparisons use the real host path.
	Some(fs::canonicalize(value).unwrap_or_else(|_| PathBuf::from(value)))
}

pub fn parse(text: &str, origin: &Path) -> io::Result<BrokerConfig> {
	let mut config = BrokerConfig::default();
	let mut section: Option<String> = None;

	for (index, raw_line) in text.lines().enumerate() {
		let line_no = index + 1;
		let line = raw_line.trim();
		if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
			continue;
		}
		if let Some(inner) = line.strip_prefix('[') {
			let Some(name) = inner.strip_suffix(']').map(str::trim) else {
				return Err(invalid(origin, line_no, t!("unterminated section header", "kapanmamış bölüm başlığı")));
			};
			if !lxc::valid_container_name(name) {
				return Err(invalid(origin, line_no, t!("invalid container name: {name:?}", "geçersiz kapsayıcı adı: {name:?}")));
			}
			config.container_allows.entry(name.to_string()).or_default();
			section = Some(name.to_string());
			continue;
		}
		let Some((key, value)) = line.split_once('=') else {
			return Err(invalid(origin, line_no, t!("expected 'key = value'", "'anahtar = değer' bekleniyordu")));
		};
		let key = key.trim();
		let value = value.trim();
		let Some(path) = host_path(value) else {
			return Err(invalid(origin, line_no, t!("absolute path expected: {value:?}", "mutlak yol bekleniyordu: {value:?}")));
		};
		match (&section, key) {
			(None, "mount_root") => config.mount_roots.push(path),
			(Some(name), "allow") => config.container_allows.get_mut(name).unwrap().push(path),
			(None, other) | (Some(_), other) => {
				return Err(invalid(origin, line_no, t!("unknown key here: {other:?}", "burada bilinmeyen anahtar: {other:?}")));
			}
		}
	}
	Ok(config)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_roots_and_sections() {
		let text = "# comment\nmount_root = /nonexistent/backup\n\n[ct101]\nallow = /nonexistent/extra\n[ct102]\n";
		let config = parse(text, Path::new("test.conf")).unwrap();
		assert_eq!(config.mount_roots, vec![PathBuf::from("/nonexistent/backup")]);
		assert_eq!(
			config.roots_for("ct101"),
			vec![PathBuf::from("/nonexistent/backup"), PathBuf::from("/nonexistent/extra")]
		);
		assert_eq!(config.roots_for("ct102"), vec![PathBuf::from("/nonexistent/backup")]);
		assert_eq!(config.roots_for("other"), vec![PathBuf::from("/nonexistent/backup")]);
	}

	#[test]
	fn rejects_bad_input() {
		assert!(parse("mount_root = relative/path\n", Path::new("t")).is_err());
		assert!(parse("allow = /x\n", Path::new("t")).is_err());
		assert!(parse("[ct101]\nmount_root = /x\n", Path::new("t")).is_err());
		assert!(parse("[a/b]\n", Path::new("t")).is_err());
		assert!(parse("[ct101\n", Path::new("t")).is_err());
	}
}
