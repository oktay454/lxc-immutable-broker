//! Host-side knowledge about LXC containers.
//!
//! Nothing here is read from inside the container: the container is identified
//! through its LXC monitor process (host root) and its mounts are read from the
//! container's configuration file on the host.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::t;

pub const DEFAULT_LXC_PATH: &str = "/var/lib/lxc";
const MAX_INCLUDE_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerId {
	pub lxc_path: PathBuf,
	pub name: String,
}

impl ContainerId {
	pub fn config_path(&self) -> PathBuf {
		self.lxc_path.join(&self.name).join("config")
	}
}

pub fn valid_container_name(name: &str) -> bool {
	!name.is_empty() && name.len() <= 255 && name != "." && name != ".." && !name.contains('/') && !name.chars().any(char::is_whitespace)
}

/// Identifies the container served by an LXC monitor process.
///
/// LXC names its monitor "[lxc monitor] <lxcpath> <name>" (lxccontainer.c).
/// If that title is not available, the monitor cgroup "lxc.monitor.<name>" is used
/// together with the default lxcpath.
pub fn identify_monitor(pid: i32) -> io::Result<ContainerId> {
	if let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) {
		if let Some(id) = parse_monitor_title(&raw) {
			return Ok(id);
		}
	}
	let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
	parse_monitor_cgroup(&cgroup).ok_or_else(|| {
		io::Error::new(
			io::ErrorKind::NotFound,
			t!("process {pid} is not an LXC monitor", "{pid} numaralı süreç bir LXC izleyicisi değil"),
		)
	})
}

pub fn parse_monitor_title(raw: &[u8]) -> Option<ContainerId> {
	let text = String::from_utf8_lossy(raw).replace('\0', " ");
	let tokens: Vec<&str> = text.split_whitespace().collect();
	match tokens.as_slice() {
		["[lxc", "monitor]", lxc_path, name] if lxc_path.starts_with('/') && valid_container_name(name) => Some(ContainerId {
			lxc_path: PathBuf::from(lxc_path),
			name: name.to_string(),
		}),
		_ => None,
	}
}

pub fn parse_monitor_cgroup(text: &str) -> Option<ContainerId> {
	for line in text.lines() {
		let Some(path) = line.splitn(3, ':').nth(2) else {
			continue;
		};
		for component in path.split('/') {
			if let Some(name) = component.strip_prefix("lxc.monitor.") {
				if valid_container_name(name) {
					return Some(ContainerId {
						lxc_path: PathBuf::from(DEFAULT_LXC_PATH),
						name: name.to_string(),
					});
				}
			}
		}
	}
	None
}

/// Host source paths of the container's writable bind mounts
/// (`lxc.mount.entry` with `bind`/`rbind`, without `ro`), following `lxc.include`.
pub fn writable_bind_sources(config_path: &Path) -> io::Result<Vec<PathBuf>> {
	let mut sources = Vec::new();
	collect(config_path, 0, true, &mut sources)?;
	Ok(sources)
}

fn collect(path: &Path, depth: usize, required: bool, sources: &mut Vec<PathBuf>) -> io::Result<()> {
	if depth > MAX_INCLUDE_DEPTH {
		return Ok(());
	}
	let text = match fs::read_to_string(path) {
		Ok(text) => text,
		Err(_) if !required => return Ok(()),
		Err(error) => return Err(error),
	};
	for raw_line in text.lines() {
		let line = raw_line.trim();
		if line.starts_with('#') {
			continue;
		}
		let Some((key, value)) = line.split_once('=') else {
			continue;
		};
		match key.trim() {
			"lxc.mount.entry" => {
				if let Some(source) = parse_mount_entry(value.trim()) {
					sources.push(source);
				}
			}
			"lxc.include" => include(Path::new(value.trim()), depth + 1, sources)?,
			_ => {}
		}
	}
	Ok(())
}

fn include(path: &Path, depth: usize, sources: &mut Vec<PathBuf>) -> io::Result<()> {
	if path.is_dir() {
		let mut files: Vec<PathBuf> = fs::read_dir(path)?
			.filter_map(|entry| entry.ok().map(|e| e.path()))
			.filter(|p| p.extension().is_some_and(|ext| ext == "conf"))
			.collect();
		files.sort();
		for file in files {
			collect(&file, depth, false, sources)?;
		}
		Ok(())
	} else {
		collect(path, depth, false, sources)
	}
}

/// Decodes fstab-style octal escapes such as `\040` (space).
fn unescape(field: &str) -> String {
	let bytes = field.as_bytes();
	let mut out = Vec::with_capacity(bytes.len());
	let mut i = 0;
	while i < bytes.len() {
		if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
			let value = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
			out.push(value);
			i += 4;
		} else {
			out.push(bytes[i]);
			i += 1;
		}
	}
	String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_mount_entry(value: &str) -> Option<PathBuf> {
	let fields: Vec<&str> = value.split_whitespace().collect();
	if fields.len() < 4 {
		return None;
	}
	let options: Vec<&str> = fields[3].split(',').collect();
	let is_bind = options.iter().any(|o| *o == "bind" || *o == "rbind");
	if !is_bind || options.contains(&"ro") {
		return None;
	}
	let source = unescape(fields[0]);
	if !source.starts_with('/') {
		return None;
	}
	Some(fs::canonicalize(&source).unwrap_or_else(|_| PathBuf::from(source)))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn monitor_title() {
		let raw = b"[lxc monitor] /var/lib/lxc backup01\0\0\0";
		assert_eq!(
			parse_monitor_title(raw),
			Some(ContainerId {
				lxc_path: PathBuf::from("/var/lib/lxc"),
				name: "backup01".into()
			})
		);
		assert_eq!(parse_monitor_title(b"[lxc monitor]\0/srv/lxc\0ct1\0").unwrap().name, "ct1");
		assert_eq!(parse_monitor_title(b"/usr/bin/lxc-start\0-n\0ct1\0"), None);
		assert_eq!(parse_monitor_title(b"[lxc monitor] /var/lib/lxc ../etc"), None);
	}

	#[test]
	fn monitor_cgroup() {
		let id = parse_monitor_cgroup("0::/lxc.monitor.backup01\n").unwrap();
		assert_eq!(id.name, "backup01");
		assert_eq!(parse_monitor_cgroup("0::/system.slice/ssh.service\n"), None);
	}

	#[test]
	fn mount_entries() {
		let entry = |v| parse_mount_entry(v).map(|p| p.to_string_lossy().into_owned());
		assert_eq!(entry("/nonexistent/repo mnt/repo none bind,create=dir 0 0").as_deref(), Some("/nonexistent/repo"));
		assert_eq!(entry("/nonexistent/repo mnt/repo none rbind,idmap=container,nosuid 0 0").as_deref(), Some("/nonexistent/repo"));
		assert_eq!(entry("/nonexistent/a\\040b mnt/x none bind 0 0").as_deref(), Some("/nonexistent/a b"));
		assert_eq!(entry("/nonexistent/share mnt/share none bind,ro 0 0"), None);
		assert_eq!(entry("proc proc proc nodev,noexec,nosuid 0 0"), None);
		assert_eq!(entry("tmpfs dev/shm tmpfs defaults 0 0"), None);
	}
}
