//! A file system in memory, as an example for the `dokan` crate.
//!
//! It supports alternate streams, security descriptors and mapped files. The
//! content is lost at the unmount.
//!
//! Run it with `cargo run --example memfs -- --mount-point M:`.

mod create;
mod entry;
mod handler;
mod name;
mod path;
mod rename;
mod security;

use std::error::Error;

use clap::Parser;
use dokan::{MountFlags, MountOptions};

use crate::handler::MemFs;

/// Mount a file system in memory.
#[derive(Debug, Parser)]
struct Arguments {
    /// Drive letter, or an empty directory on an NTFS volume.
    #[arg(short, long)]
    mount_point: String,
    /// Handle one request at a time.
    #[arg(short = 't', long)]
    single_thread: bool,
    /// Print the debug messages of Dokany.
    #[arg(short, long)]
    dokan_debug: bool,
    /// Mount as a removable drive.
    #[arg(short, long)]
    removable: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse();
    let mut flags = MountFlags::ALT_STREAM;
    flags.set(
        MountFlags::DEBUG | MountFlags::STDERR,
        arguments.dokan_debug,
    );
    flags.set(MountFlags::REMOVABLE, arguments.removable);

    let volume = MountOptions::new()
        .flags(flags)
        .single_thread(arguments.single_thread)
        .mount(MemFs::new()?, &arguments.mount_point)?;
    println!("Mounted. Press Ctrl+C to unmount.");

    let handle = volume.handle();
    ctrlc::set_handler(move || {
        if let Err(error) = handle.unmount() {
            eprintln!("cannot unmount: {error}");
        }
    })?;
    // The volume serves requests until the handler above or another program
    // unmounts it.
    volume.wait();
    println!("Unmounted.");
    Ok(())
}
