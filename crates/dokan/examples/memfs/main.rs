//! A file system in memory, as an example for the `dokan` crate.
//!
//! It supports alternate streams, security descriptors and mapped files. The
//! content is lost at the unmount.
//!
//! Run it with `cargo run --example memfs -- M:`.

mod create;
mod entry;
mod handler;
mod name;
mod path;
mod rename;
mod security;

use std::{env, error::Error, process};

use dokan::{MountFlags, MountOptions};

use crate::handler::MemFs;

const USAGE: &str = "\
Mount a file system in memory.

Usage: memfs [OPTIONS] <MOUNT_POINT>

The mount point is a drive letter, or an empty directory on an NTFS volume.

Options:
  --single-thread  Handle one request at a time
  --debug          Print the debug messages of Dokany
  --removable      Mount as a removable drive
  --help           Print this text";

fn exit_with_usage() -> ! {
    eprintln!("{USAGE}");
    process::exit(2);
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut flags = MountFlags::ALT_STREAM;
    let mut options = MountOptions::new();
    let mut mount_point = None;
    for argument in env::args().skip(1) {
        match argument.as_str() {
            "--single-thread" => options = options.single_thread(true),
            "--debug" => flags |= MountFlags::DEBUG | MountFlags::STDERR,
            "--removable" => flags |= MountFlags::REMOVABLE,
            "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            text if text.starts_with('-') || mount_point.is_some() => exit_with_usage(),
            _ => mount_point = Some(argument),
        }
    }
    let mount_point = mount_point.unwrap_or_else(|| exit_with_usage());

    let volume = options.flags(flags).mount(MemFs::new()?, &mount_point)?;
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
