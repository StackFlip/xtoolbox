#![forbid(unsafe_code)]

//! JetBrains-Toolbox-style GPUI desktop client for `xtoolbox`.
//!
//! Speaks exclusively to the local `xtoolbox serve` daemon over its `0600`
//! `STATE/rpc.sock` UNIX domain socket, keeping core CLI builds free of GUI,
//! X11, Wayland, or Vulkan dependencies.

pub mod client;
pub mod state;
pub mod ui;
