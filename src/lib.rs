//! SplashOS Passwords (see README.md).

pub mod ask;
pub mod authenticator;
pub mod client;
pub mod codes;
pub mod control;
pub mod core;
pub mod gui;
pub mod keyring;
pub mod login;
pub mod managers;
pub mod otp;
pub mod offer;
pub mod picker;
pub mod qr;
pub mod screen;
pub mod session;
pub mod typing;
pub mod vault;
pub mod wayfire;
pub mod window;
pub use splash_ui as ui;

pub const APP_ID: &str = "com.splashos.Passwords";
