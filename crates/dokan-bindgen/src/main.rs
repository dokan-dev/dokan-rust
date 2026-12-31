//! Writes the Rust declarations of the Dokany headers to `dokan-sys`.
//!
//! The program needs libclang and the Windows SDK. A build of `dokan-sys` does
//! not run it, because Git tracks its output.

use std::{error::Error, fs, path::Path};

fn main() -> Result<(), Box<dyn Error>> {
    let sys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dokan-sys");
    let output = sys.join("src/bindings.rs");
    let include = |directory: &str| format!("-I{}", sys.join(directory).display());

    let bindings = bindgen::Builder::default()
        .header(sys.join("bindings/wrapper.h").display().to_string())
        // The layout assertions below hold for a target of 64 bits.
        .clang_arg("--target=x86_64-pc-windows-msvc")
        .clang_arg(include("src/dokany/sys"))
        .clang_arg(include("src/dokany/dokan"))
        .clang_args(["-DUNICODE", "-D_UNICODE"])
        .clang_args(["-DWINVER=0x0A00", "-D_WIN32_WINNT=0x0A00"])
        .allowlist_function("Dokan.*")
        .allowlist_type("DOKAN_.*")
        .allowlist_type("P?DOKAN_.*")
        .allowlist_type("PFillFind.*")
        // DOKANAPI and DOKAN_CALLBACK are `__stdcall`. That is "system" on
        // each target, but libclang reports it as "C" for 64 bits.
        .override_abi(bindgen::Abi::System, ".*")
        .default_macro_constant_type(bindgen::MacroTypeVariation::Signed)
        .generate()?;

    // bindgen emits the sizes and offsets of the target above. The structures
    // with a pointer are smaller on x86. `dokan-sys` holds the lint attributes.
    let text = bindings.to_string();
    let attribute = "#[allow(clippy::unnecessary_operation, clippy::identity_op)]";
    if !text.contains(attribute) {
        return Err("bindgen emits another attribute for a layout check".into());
    }
    let text = text.replace(attribute, "#[cfg(target_pointer_width = \"64\")]");
    fs::write(&output, text)?;
    println!("wrote {}. Run `cargo fmt` now.", output.display());
    Ok(())
}
