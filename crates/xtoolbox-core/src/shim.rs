//! `argv[0]` Shim dispatch and `XTOOLBOX_BYPASS` loop prevention (ADR-001 & ADR-002).

use crate::CoreError;

/// Environment variable allowing callers to skip specific Shims and avoid recursion.
pub const ENV_XTOOLBOX_BYPASS: &str = "XTOOLBOX_BYPASS";

/// Maximum comma-separated entries accepted in `XTOOLBOX_BYPASS`.
///
/// Six Shims exist (`xtool`, `swift`, `simctl`, `xcrun`, `xdev`, `xsim`), plus `all`; a
/// cap of 32 easily covers duplicates or future shims while bounding parsing.
pub const BYPASS_ENTRIES_MAX: u32 = 32;

/// Managed tool invoked through a `DATA/bin` symlink Shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShimTool {
    /// `xtool` `AppImage` Shim.
    Xtool,
    /// Managed `swift` toolchain Shim (absent in `system-first` mode).
    Swift,
    /// Apple `simctl` interface Shim (macOS passthrough; Linux `xsim` in Stage 3).
    Simctl,
    /// Apple `xcrun` Shim, on Linux only: runs `simctl`, `swift` and tools on `PATH`.
    Xcrun,
    /// `xdev` sibling CLI Shim in `DATA/bin`.
    Xdev,
    /// `xsim` simulator CLI Shim in `DATA/bin`.
    Xsim,
}

impl ShimTool {
    /// Canonical program name used for symlinks and `XTOOLBOX_BYPASS`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xtool => "xtool",
            Self::Swift => "swift",
            Self::Simctl => "simctl",
            Self::Xcrun => "xcrun",
            Self::Xdev => "xdev",
            Self::Xsim => "xsim",
        }
    }

    /// Maps a bare program basename to a managed Shim, if any.
    ///
    /// # Panics
    ///
    /// Panics only if an internal canonical-name invariant is violated.
    #[must_use]
    pub fn from_program_name(program_name: &str) -> Option<Self> {
        let stripped = strip_executable_suffix(program_name);
        let parsed = match stripped {
            "xtool" => Some(Self::Xtool),
            "swift" => Some(Self::Swift),
            "simctl" => Some(Self::Simctl),
            "xcrun" => Some(Self::Xcrun),
            "xdev" => Some(Self::Xdev),
            "xsim" => Some(Self::Xsim),
            _ => None,
        };
        if let Some(tool) = parsed {
            assert_eq!(tool.as_str(), stripped);
        }
        parsed
    }
}

/// Top-level dispatch mode inferred from `argv[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvocationMode {
    /// Normal `xtoolbox` CLI invocation.
    Toolbox,
    /// Direct invocation through a symlinked Shim in `DATA/bin`.
    Shim(ShimTool),
}

/// Resolves `argv[0]` into either normal `xtoolbox` mode or a Shim tool.
#[must_use]
pub fn resolve_invocation(argv0: Option<&str>) -> InvocationMode {
    let Some(raw_argv0) = argv0 else {
        return InvocationMode::Toolbox;
    };
    let basename = extract_basename(raw_argv0);
    match ShimTool::from_program_name(basename) {
        Some(tool) => InvocationMode::Shim(tool),
        None => InvocationMode::Toolbox,
    }
}

/// Prefixed subcommand invoking a managed tool through `xtoolbox <tool> ...` (ADR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrefixedTool {
    /// `xtoolbox xtool ...`
    Xtool,
    /// `xtoolbox swift ...`
    Swift,
    /// `xtoolbox simctl ...`
    Simctl,
    /// `xtoolbox xsim ...` (reserved for Stage 3 simulator maintenance)
    Xsim,
    /// `xtoolbox xdev ...` (Managed Sibling execution with exported `XTOOLBOX_*` paths)
    Xdev,
}

impl PrefixedTool {
    /// Canonical subcommand name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xtool => "xtool",
            Self::Swift => "swift",
            Self::Simctl => "simctl",
            Self::Xsim => "xsim",
            Self::Xdev => "xdev",
        }
    }

    /// Converts this prefixed command into its corresponding [`ShimTool`].
    #[must_use]
    pub const fn as_shim_tool(self) -> ShimTool {
        match self {
            Self::Xtool => ShimTool::Xtool,
            Self::Swift => ShimTool::Swift,
            Self::Simctl => ShimTool::Simctl,
            Self::Xsim => ShimTool::Xsim,
            Self::Xdev => ShimTool::Xdev,
        }
    }
}

/// Maps explicit `xtoolbox <subcommand>` dispatch for wrapped developer tools (ADR-001).
#[must_use]
pub fn resolve_prefixed_subcommand(subcommand: Option<&str>) -> Option<PrefixedTool> {
    match subcommand {
        Some("xtool") => Some(PrefixedTool::Xtool),
        Some("swift") => Some(PrefixedTool::Swift),
        Some("simctl") => Some(PrefixedTool::Simctl),
        Some("xsim") => Some(PrefixedTool::Xsim),
        Some("xdev") => Some(PrefixedTool::Xdev),
        _ => None,
    }
}

/// Maps explicit `xtoolbox <subcommand>` dispatch when it shares a Shim path.
#[must_use]
pub fn resolve_toolbox_subcommand(subcommand: Option<&str>) -> Option<ShimTool> {
    resolve_prefixed_subcommand(subcommand).map(PrefixedTool::as_shim_tool)
}

const BYPASS_BIT_ALL: u8 = 1 << 0;
const BYPASS_BIT_XTOOL: u8 = 1 << 1;
const BYPASS_BIT_SWIFT: u8 = 1 << 2;
const BYPASS_BIT_SIMCTL: u8 = 1 << 3;
const BYPASS_BIT_XDEV: u8 = 1 << 4;
const BYPASS_BIT_XSIM: u8 = 1 << 5;
const BYPASS_BIT_XCRUN: u8 = 1 << 6;

/// Parsed `XTOOLBOX_BYPASS` policy stored as a compact bitmask with zero heap allocation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BypassPolicy {
    mask: u8,
}

impl BypassPolicy {
    /// Parses a comma-separated `XTOOLBOX_BYPASS` value.
    ///
    /// Recognized tokens: `all`, `1`, `xtool`, `swift`, `simctl`, `xcrun`, `xdev`, `xsim`.
    /// Unknown tokens are ignored so forward-compatible shims do not break older binaries.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::BypassListTooLarge`] if more than [`BYPASS_ENTRIES_MAX`]
    /// comma-separated entries are supplied.
    ///
    /// # Panics
    ///
    /// Panics only if the internal entry-count upper bound invariant is violated.
    pub fn parse(raw: Option<&str>) -> Result<Self, CoreError> {
        let Some(value) = raw else {
            return Ok(Self::default());
        };
        let mut policy = Self::default();
        let mut entry_count: u32 = 0;

        for token in value.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            entry_count = entry_count.saturating_add(1);
            if entry_count > BYPASS_ENTRIES_MAX {
                return Err(CoreError::BypassListTooLarge {
                    entry_count,
                    max_entries: BYPASS_ENTRIES_MAX,
                });
            }
            policy.apply_token(trimmed);
        }

        assert!(entry_count <= BYPASS_ENTRIES_MAX);
        Ok(policy)
    }

    /// Returns whether the given Shim tool must be bypassed.
    #[must_use]
    pub const fn is_bypassed(self, tool: ShimTool) -> bool {
        if (self.mask & BYPASS_BIT_ALL) != 0 {
            return true;
        }
        let bit = match tool {
            ShimTool::Xtool => BYPASS_BIT_XTOOL,
            ShimTool::Swift => BYPASS_BIT_SWIFT,
            ShimTool::Simctl => BYPASS_BIT_SIMCTL,
            ShimTool::Xcrun => BYPASS_BIT_XCRUN,
            ShimTool::Xdev => BYPASS_BIT_XDEV,
            ShimTool::Xsim => BYPASS_BIT_XSIM,
        };
        (self.mask & bit) != 0
    }

    fn apply_token(&mut self, token: &str) {
        if token.eq_ignore_ascii_case("all") || token == "1" {
            self.mask |= BYPASS_BIT_ALL;
            return;
        }
        if let Some(tool) = ShimTool::from_program_name(token) {
            let bit = match tool {
                ShimTool::Xtool => BYPASS_BIT_XTOOL,
                ShimTool::Swift => BYPASS_BIT_SWIFT,
                ShimTool::Simctl => BYPASS_BIT_SIMCTL,
                ShimTool::Xcrun => BYPASS_BIT_XCRUN,
                ShimTool::Xdev => BYPASS_BIT_XDEV,
                ShimTool::Xsim => BYPASS_BIT_XSIM,
            };
            self.mask |= bit;
        }
    }
}

fn extract_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    assert!(basename.len() <= path.len());
    basename
}

fn strip_executable_suffix(name: &str) -> &str {
    let stripped = name.strip_suffix(".exe").unwrap_or(name);
    assert!(stripped.len() <= name.len());
    stripped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_argv0_for_toolbox_and_shims() {
        assert_eq!(resolve_invocation(None), InvocationMode::Toolbox);
        assert_eq!(resolve_invocation(Some("")), InvocationMode::Toolbox);
        assert_eq!(
            resolve_invocation(Some("/home/dev/.local/share/xtoolbox/bin/xtoolbox")),
            InvocationMode::Toolbox
        );
        assert_eq!(
            resolve_invocation(Some("/home/dev/.local/share/xtoolbox/bin/xtool")),
            InvocationMode::Shim(ShimTool::Xtool)
        );
        assert_eq!(
            resolve_invocation(Some("swift")),
            InvocationMode::Shim(ShimTool::Swift)
        );
        assert_eq!(
            resolve_invocation(Some("/usr/local/bin/simctl")),
            InvocationMode::Shim(ShimTool::Simctl)
        );
        assert_eq!(
            resolve_invocation(Some("simctl.exe")),
            InvocationMode::Shim(ShimTool::Simctl)
        );
        assert_eq!(
            resolve_invocation(Some("/data/bin/xcrun")),
            InvocationMode::Shim(ShimTool::Xcrun)
        );
        assert_eq!(
            resolve_invocation(Some("xdev")),
            InvocationMode::Shim(ShimTool::Xdev)
        );
        assert_eq!(
            resolve_invocation(Some("xdev.exe")),
            InvocationMode::Shim(ShimTool::Xdev)
        );
        assert_eq!(
            resolve_invocation(Some("/usr/local/bin/xsim")),
            InvocationMode::Shim(ShimTool::Xsim)
        );
        assert_eq!(
            resolve_invocation(Some("xsim")),
            InvocationMode::Shim(ShimTool::Xsim)
        );
    }

    #[test]
    fn resolves_toolbox_prefixed_subcommands() {
        assert_eq!(
            resolve_prefixed_subcommand(Some("xtool")),
            Some(PrefixedTool::Xtool)
        );
        assert_eq!(
            resolve_prefixed_subcommand(Some("swift")),
            Some(PrefixedTool::Swift)
        );
        assert_eq!(
            resolve_prefixed_subcommand(Some("simctl")),
            Some(PrefixedTool::Simctl)
        );
        assert_eq!(
            resolve_prefixed_subcommand(Some("xsim")),
            Some(PrefixedTool::Xsim)
        );
        assert_eq!(
            resolve_prefixed_subcommand(Some("xdev")),
            Some(PrefixedTool::Xdev)
        );
        assert_eq!(resolve_prefixed_subcommand(Some("status")), None);
        assert_eq!(resolve_prefixed_subcommand(None), None);

        assert_eq!(
            resolve_toolbox_subcommand(Some("simctl")),
            Some(ShimTool::Simctl)
        );
        assert_eq!(
            resolve_toolbox_subcommand(Some("xtool")),
            Some(ShimTool::Xtool)
        );
        assert_eq!(
            resolve_toolbox_subcommand(Some("swift")),
            Some(ShimTool::Swift)
        );
        assert_eq!(
            resolve_toolbox_subcommand(Some("xsim")),
            Some(ShimTool::Xsim)
        );
        assert_eq!(
            resolve_toolbox_subcommand(Some("xdev")),
            Some(ShimTool::Xdev)
        );
        assert_eq!(resolve_toolbox_subcommand(Some("status")), None);
        assert_eq!(resolve_toolbox_subcommand(None), None);
    }

    #[test]
    fn bypass_policy_handles_valid_and_oversized_lists() {
        let empty = BypassPolicy::parse(None).unwrap();
        assert!(!empty.is_bypassed(ShimTool::Xtool));
        assert!(!empty.is_bypassed(ShimTool::Simctl));
        assert!(!empty.is_bypassed(ShimTool::Xdev));
        assert!(!empty.is_bypassed(ShimTool::Xsim));

        let selective = BypassPolicy::parse(Some(" xtool , simctl , xdev , unknown ")).unwrap();
        assert!(selective.is_bypassed(ShimTool::Xtool));
        assert!(!selective.is_bypassed(ShimTool::Swift));
        assert!(selective.is_bypassed(ShimTool::Simctl));
        assert!(selective.is_bypassed(ShimTool::Xdev));
        assert!(!selective.is_bypassed(ShimTool::Xsim));

        let xcrun_only = BypassPolicy::parse(Some("xcrun")).unwrap();
        assert!(xcrun_only.is_bypassed(ShimTool::Xcrun));
        assert!(!xcrun_only.is_bypassed(ShimTool::Simctl));

        let xsim_only = BypassPolicy::parse(Some("xsim")).unwrap();
        assert!(xsim_only.is_bypassed(ShimTool::Xsim));
        assert!(!xsim_only.is_bypassed(ShimTool::Xdev));

        let all = BypassPolicy::parse(Some("all")).unwrap();
        assert!(all.is_bypassed(ShimTool::Xtool));
        assert!(all.is_bypassed(ShimTool::Swift));
        assert!(all.is_bypassed(ShimTool::Simctl));
        assert!(all.is_bypassed(ShimTool::Xdev));
        assert!(all.is_bypassed(ShimTool::Xsim));

        let numeric_all = BypassPolicy::parse(Some("1")).unwrap();
        assert!(numeric_all.is_bypassed(ShimTool::Swift));
        assert!(numeric_all.is_bypassed(ShimTool::Xdev));
        assert!(numeric_all.is_bypassed(ShimTool::Xsim));

        let oversized = vec!["xtool"; (BYPASS_ENTRIES_MAX as usize) + 1].join(",");
        assert_eq!(
            BypassPolicy::parse(Some(&oversized)),
            Err(CoreError::BypassListTooLarge {
                entry_count: BYPASS_ENTRIES_MAX + 1,
                max_entries: BYPASS_ENTRIES_MAX,
            })
        );
    }
}
