//! Per-project `.xtool-version` pin discovery and validation.
//!
//! Walks ancestor directories cleanly without ambient `cwd` lookups so tools can
//! pin exact versions of `xtool`, `swift`, or `xsim` per repository.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::atomic::read_bounded;
use crate::manifest::ComponentId;
use crate::{CoreError, validate_version_str};

/// Canonical per-project toolchain pin filename.
pub const PROJECT_PIN_FILENAME: &str = ".xtool-version";

/// Maximum accepted size for `.xtool-version` (4 KiB).
pub const PROJECT_PIN_BYTES_MAX: u64 = 4_096;

/// Maximum ancestor directory depth scanned when searching for `.xtool-version`.
pub const PROJECT_SEARCH_DEPTH_MAX: usize = 64;

/// Parsed per-project component version pins from `.xtool-version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPins {
    /// Filesystem path to the discovered `.xtool-version` file.
    pub source_path: PathBuf,
    /// Validated map from managed component identifier to pinned version string.
    pub pins: BTreeMap<ComponentId, String>,
}

impl ProjectPins {
    /// Returns the pinned version for `component`, if specified in `.xtool-version`.
    #[must_use]
    pub fn version_for(&self, component: ComponentId) -> Option<&str> {
        self.pins.get(&component).map(String::as_str)
    }
}

/// Parses and validates `.xtool-version` file contents from `source_path`.
///
/// Accepts either a single bare version line (pinning `xtool`) or one or more
/// `key = value` lines (`xtool`, `swift`, `xsim`), ignoring blank lines and
/// `#` comments.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] or [`CoreError::InvalidVersion`] on
/// malformed lines, unknown component keys, duplicate keys, or mixed formats.
pub fn parse_project_pins(source_path: &Path, raw: &str) -> Result<ProjectPins, CoreError> {
    let mut pins = BTreeMap::new();
    let mut saw_bare = false;
    let mut saw_kv = false;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx.saturating_add(1);
        let line = strip_comment_or_trim(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some((key_raw, val_raw)) = line.split_once('=') {
            if saw_bare {
                return Err(CoreError::ConfigInvalid {
                    message: format!(
                        "{}:{line_no}: cannot mix key=value lines with bare version syntax",
                        source_path.display()
                    ),
                });
            }
            saw_kv = true;
            insert_kv_pin(source_path, line_no, key_raw, val_raw, &mut pins)?;
        } else {
            if saw_kv || saw_bare {
                return Err(CoreError::ConfigInvalid {
                    message: format!(
                        "{}:{line_no}: bare version syntax allows only a single version line",
                        source_path.display()
                    ),
                });
            }
            saw_bare = true;
            let clean = strip_matching_quotes(line)?;
            validate_version_str(clean)?;
            pins.insert(ComponentId::Xtool, clean.to_owned());
        }
    }

    Ok(ProjectPins {
        source_path: source_path.to_path_buf(),
        pins,
    })
}

/// Walks ancestors from `start_dir` (up to [`PROJECT_SEARCH_DEPTH_MAX`]) for `.xtool-version`.
///
/// # Errors
///
/// Returns [`CoreError::FileTooLarge`], [`CoreError::ConfigParse`],
/// [`CoreError::ConfigInvalid`], [`CoreError::InvalidVersion`], or [`CoreError::Io`]
/// if the discovered file cannot be read or is invalid.
pub fn discover_project_pins(start_dir: &Path) -> Result<Option<ProjectPins>, CoreError> {
    for dir in start_dir.ancestors().take(PROJECT_SEARCH_DEPTH_MAX) {
        let candidate = dir.join(PROJECT_PIN_FILENAME);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let bytes = read_bounded(&candidate, PROJECT_PIN_BYTES_MAX)?;
        let text = String::from_utf8(bytes).map_err(|err| CoreError::ConfigParse {
            path: candidate.clone(),
            message: format!("invalid UTF-8: {err}"),
        })?;
        return parse_project_pins(&candidate, &text).map(Some);
    }
    Ok(None)
}

fn strip_comment_or_trim(raw_line: &str) -> &str {
    let trimmed = raw_line.trim();
    if trimmed.starts_with('#') {
        return "";
    }
    match trimmed.split_once(" #") {
        Some((before, _)) => before.trim(),
        None => trimmed,
    }
}

fn strip_matching_quotes(raw: &str) -> Result<&str, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: String::from("empty version value in .xtool-version"),
        });
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(inner.trim());
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(inner.trim());
    }
    Ok(trimmed)
}

fn insert_kv_pin(
    source_path: &Path,
    line_no: usize,
    key_raw: &str,
    val_raw: &str,
    pins: &mut BTreeMap<ComponentId, String>,
) -> Result<(), CoreError> {
    let key = key_raw.trim();
    let component = match key {
        "xtool" => ComponentId::Xtool,
        "swift" => ComponentId::Swift,
        "xsim" => ComponentId::Xsim,
        "xdev" => ComponentId::Xdev,
        other => {
            return Err(CoreError::ConfigInvalid {
                message: format!(
                    "{}:{line_no}: unknown component key '{other}' in .xtool-version \
                     (expected xtool, swift, xsim, or xdev)",
                    source_path.display()
                ),
            });
        }
    };
    let val = strip_matching_quotes(val_raw)?;
    validate_version_str(val)?;
    if pins.insert(component, val.to_owned()).is_some() {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "{}:{line_no}: duplicate component key '{key}' in .xtool-version",
                source_path.display()
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parses_bare_version_and_multi_component_pins_with_comments_and_quotes() {
        let bare =
            parse_project_pins(Path::new("/proj/.xtool-version"), "\n# comment\n1.24.0\n").unwrap();
        assert_eq!(bare.version_for(ComponentId::Xtool), Some("1.24.0"));
        assert_eq!(bare.version_for(ComponentId::Swift), None);

        let multi_raw = "\
# toolchain pins
xtool = \"1.24.0\"
swift = '6.4.3' # inline comment
xsim = 0.1.0-dev
";
        let multi = parse_project_pins(Path::new("/proj/.xtool-version"), multi_raw).unwrap();
        assert_eq!(multi.version_for(ComponentId::Xtool), Some("1.24.0"));
        assert_eq!(multi.version_for(ComponentId::Swift), Some("6.4.3"));
        assert_eq!(multi.version_for(ComponentId::Xsim), Some("0.1.0-dev"));
    }

    #[test]
    fn discovers_nearest_ancestor_project_pin_file() {
        let dir = TempDir::new().unwrap();
        let root_pin = dir.path().join(PROJECT_PIN_FILENAME);
        let sub = dir.path().join("Packages/App/Sources");
        fs::create_dir_all(&sub).unwrap();
        fs::write(&root_pin, "xtool = 1.24.0\nxsim = 0.1.0-dev\n").unwrap();

        let found = discover_project_pins(&sub).unwrap().unwrap();
        assert_eq!(found.source_path, root_pin);
        assert_eq!(found.version_for(ComponentId::Xtool), Some("1.24.0"));
        assert_eq!(found.version_for(ComponentId::Xsim), Some("0.1.0-dev"));

        let isolated = TempDir::new().unwrap();
        assert!(discover_project_pins(isolated.path()).unwrap().is_none());
    }

    #[test]
    fn rejects_invalid_keys_duplicates_traversal_and_mixed_syntax() {
        let p = Path::new("/proj/.xtool-version");
        assert!(parse_project_pins(p, "xtoolbox = 0.1.0").is_err());
        assert!(parse_project_pins(p, "xtool = 1.0\nxtool = 2.0").is_err());
        assert!(parse_project_pins(p, "xtool = ../escape").is_err());
        assert!(parse_project_pins(p, "1.24.0\nswift = 6.4.3").is_err());
        assert!(parse_project_pins(p, "1.24.0\n1.25.0").is_err());
    }
}
