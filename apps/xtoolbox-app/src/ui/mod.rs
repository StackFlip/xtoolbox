//! Cupertino UI controls, navigation model, and Setup + Workspace application views.

pub mod about_view;
pub mod appearance_view;
pub mod apple_store_view;
pub mod components_view;
pub mod cupertino_controls;
pub mod cupertino_toast;
pub mod nav;
pub mod sections_view;
pub mod setup_modals;
pub mod setup_view;
pub mod shell_view;
pub mod simulators_catalog;
pub mod simulators_ops;
pub mod simulators_view;
pub mod tools_mcp_view;
pub mod upload_sign_view;

pub use shell_view::{AppShellWindow, build_window_options, run_app};
