//! Minimal two-language (English / Turkish) message selection.
//!
//! The language is taken from LC_ALL, LC_MESSAGES or LANG (first non-empty one).
//! Values starting with "tr" select Turkish, anything else selects English.

use std::sync::OnceLock;

static TURKISH: OnceLock<bool> = OnceLock::new();

fn detect() -> bool {
	for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
		if let Ok(value) = std::env::var(var) {
			if !value.is_empty() {
				return value.starts_with("tr");
			}
		}
	}
	false
}

pub fn is_turkish() -> bool {
	*TURKISH.get_or_init(detect)
}

/// `t!("english {x}", "türkçe {x}")` formats the message in the active language.
#[macro_export]
macro_rules! t {
	($en:literal, $tr:literal $(, $arg:expr)* $(,)?) => {
		if $crate::i18n::is_turkish() {
			format!($tr $(, $arg)*)
		} else {
			format!($en $(, $arg)*)
		}
	};
}
