//! Tests that send requests through the installed Dokany driver.
//!
//! Without a driver, each test prints a message and passes.
#![cfg(windows)]

mod files;
mod handler;
mod harness;
mod metadata;
mod minimal;
mod notifications;
mod security;
mod volume;
mod win32;
