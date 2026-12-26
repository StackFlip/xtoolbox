#![forbid(unsafe_code)]

//! Clean-slate `xtoolbox` desktop application built on `gpui-kit` with
//! Cupertino Light/Dark theming, bundled SIL OFL 1.1 `Inter` + `Geist Mono`
//! Linux typography (native `SF Pro` + `SF Mono` on macOS), and a 30-icon
//! `AppIcon` registry.

pub mod appearance;
pub mod daemon;
pub mod launch;
pub mod prefs;
pub mod setup_flow;
#[cfg(feature = "gui")]
pub mod theme;
#[cfg(feature = "gui")]
pub mod ui;
