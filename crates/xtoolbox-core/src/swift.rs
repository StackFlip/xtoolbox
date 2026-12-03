//! Internal Swift toolchain provider abstraction (ADR-002).
//!
//! In v1, `xtoolbox` always manages Swift via an isolated `swiftly` installation
//! under `DATA/tools/swift/{home,bin}` (`SWIFTLY_HOME_DIR` / `SWIFTLY_BIN_DIR`)
//! and never checks for or defers to a system Swift toolchain. Keeping this
//! behind [`SwiftProvider`] allows replacing `swiftly` with a native Rust
//! downloader later without altering any CLI surface.

use std::path::PathBuf;

use crate::paths::ToolboxPaths;

/// Environment variable isolating `swiftly`'s home directory inside `xtoolbox`.
pub const ENV_SWIFTLY_HOME_DIR: &str = "SWIFTLY_HOME_DIR";

/// Environment variable isolating `swiftly`'s shim/bin directory inside `xtoolbox`.
pub const ENV_SWIFTLY_BIN_DIR: &str = "SWIFTLY_BIN_DIR";

/// Abstraction over how `xtoolbox` locates and configures its managed Swift toolchain.
pub trait SwiftProvider: std::fmt::Debug {
    /// Short identifier of this provider implementation (for diagnostics and `--json`).
    fn provider_name(&self) -> &'static str;

    /// Path to the managed `swift` executable inside `xtoolbox`'s store.
    fn swift_binary_path(&self, paths: &ToolboxPaths) -> PathBuf;

    /// Directory prepended to `PATH` when invoking `xtool` or `xtoolbox swift`.
    fn path_prepend_dir(&self, paths: &ToolboxPaths) -> PathBuf;

    /// Environment variables exported to isolate the provider from host state.
    fn env_pairs(&self, paths: &ToolboxPaths) -> Vec<(&'static str, PathBuf)>;
}

/// v1 Swift provider backed by an isolated `swiftly` installation under `DATA/tools/swift`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IsolatedSwiftlyProvider;

impl IsolatedSwiftlyProvider {
    /// Path where the isolated `swiftly` binary itself is installed.
    #[must_use]
    pub fn swiftly_binary_path(paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir().join("swiftly")
    }
}

impl SwiftProvider for IsolatedSwiftlyProvider {
    fn provider_name(&self) -> &'static str {
        "isolated-swiftly"
    }

    fn swift_binary_path(&self, paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir().join("swift")
    }

    fn path_prepend_dir(&self, paths: &ToolboxPaths) -> PathBuf {
        paths.swiftly_bin_dir()
    }

    fn env_pairs(&self, paths: &ToolboxPaths) -> Vec<(&'static str, PathBuf)> {
        let home_dir = paths.swiftly_home_dir();
        let bin_dir = paths.swiftly_bin_dir();
        assert!(home_dir.is_absolute());
        assert!(bin_dir.is_absolute());
        vec![
            (ENV_SWIFTLY_HOME_DIR, home_dir),
            (ENV_SWIFTLY_BIN_DIR, bin_dir),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::EnvSnapshot;
    use std::path::Path;

    #[test]
    fn isolated_swiftly_stays_inside_xtoolbox_data_dir() {
        let paths = ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(PathBuf::from("/tmp/xt-isolated")),
            ..EnvSnapshot::default()
        })
        .unwrap();

        let provider = IsolatedSwiftlyProvider;
        assert_eq!(provider.provider_name(), "isolated-swiftly");
        assert_eq!(
            provider.swift_binary_path(&paths),
            Path::new("/tmp/xt-isolated/data/tools/swift/bin/swift")
        );
        assert_eq!(
            IsolatedSwiftlyProvider::swiftly_binary_path(&paths),
            Path::new("/tmp/xt-isolated/data/tools/swift/bin/swiftly")
        );
        let envs = provider.env_pairs(&paths);
        assert_eq!(
            envs,
            vec![
                (
                    ENV_SWIFTLY_HOME_DIR,
                    PathBuf::from("/tmp/xt-isolated/data/tools/swift/home")
                ),
                (
                    ENV_SWIFTLY_BIN_DIR,
                    PathBuf::from("/tmp/xt-isolated/data/tools/swift/bin")
                ),
            ]
        );
    }
}
