//! Locates or builds the native Dokany user-mode library.
//!
//! The script links the import library of an installed Dokany when an
//! environment variable of its installer names the directory. Otherwise it
//! builds the DLL and the import library from the bundled sources.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const LIBRARY_SOURCES: &str = "src/dokany/dokan";
const DRIVER_HEADERS: &str = "src/dokany/sys";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={LIBRARY_SOURCES}");
    println!("cargo:rerun-if-changed={DRIVER_HEADERS}/public.h");

    let version = bundled_version();
    let crate_version = env!("CARGO_PKG_VERSION");
    assert!(
        crate_version.ends_with(&format!("+dokan{version}")),
        "crate version {crate_version} does not name the bundled Dokany version {version}",
    );

    // docs.rs has no C toolchain for Windows, and rustdoc does not link.
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    if env::var_os("DOCS_RS").is_some() || variable("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }

    let library = format!("dokan{}", &version[..1]);
    println!("cargo:rustc-link-lib=dylib={library}");
    println!("cargo:rerun-if-env-changed=DOKAN_DLL_OUTPUT_PATH");
    let copy_to = env::var_os("DOKAN_DLL_OUTPUT_PATH").map(PathBuf::from);
    let installed = installed_library(&version[..1]);
    if let Some(directory) = &installed {
        println!("cargo:rustc-link-search=native={directory}");
    }
    if installed.is_none() || copy_to.is_some() {
        let directory = PathBuf::from(variable("OUT_DIR"));
        let dll = build_library(&library, &directory);
        if installed.is_none() {
            println!("cargo:rustc-link-search=native={}", directory.display());
        }
        if let Some(target) = copy_to {
            fs::create_dir_all(&target).expect("create the directory of DOKAN_DLL_OUTPUT_PATH");
            let target = target.join(format!("{library}.dll"));
            copy_library(&dll, &target).expect("copy the Dokany DLL");
            // Cargo runs the script again if someone removes the copy.
            println!("cargo:rerun-if-changed={}", target.display());
        }
    }
}

/// Return a variable that Cargo sets for each build script.
fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// Return the value of `DOKAN_VERSION` in the bundled header, for example `231`.
fn bundled_version() -> String {
    let path = Path::new(LIBRARY_SOURCES).join("dokan.h");
    let header = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "{}: {error}. In a Git checkout, run `git submodule update --init`",
            path.display()
        )
    });
    header
        .lines()
        .find_map(|line| line.strip_prefix("#define DOKAN_VERSION "))
        .expect("dokan.h defines DOKAN_VERSION")
        .trim()
        .to_owned()
}

/// Return the directory that the installer of Dokany states for the target.
fn installed_library(major_version: &str) -> Option<String> {
    let architecture = match variable("CARGO_CFG_TARGET_ARCH").as_str() {
        "x86" => "x86",
        "x86_64" => "x64",
        "aarch64" => "ARM64",
        other => panic!("Dokany does not support the target architecture {other}"),
    };
    let name = format!("DokanLibrary{major_version}_LibraryPath_{architecture}");
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name).ok()
}

/// Copy the DLL, and give the copy the time of the bundled header.
///
/// Cargo compares the time of the copy with the start of this script. A copy
/// with the current time would start the script for each build.
fn copy_library(dll: &Path, target: &Path) -> io::Result<()> {
    let time = fs::metadata(Path::new(LIBRARY_SOURCES).join("dokan.h"))?.modified()?;
    fs::copy(dll, target)?;
    fs::File::options()
        .write(true)
        .open(target)?
        .set_modified(time)
}

/// Build the DLL and its import library in `directory`, and return the DLL.
fn build_library(library: &str, directory: &Path) -> PathBuf {
    let mut sources: Vec<PathBuf> = fs::read_dir(LIBRARY_SOURCES)
        .expect("read the bundled Dokany sources")
        .map(|entry| entry.expect("read the bundled Dokany sources").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "c"))
        .collect();
    sources.sort();

    let dll = directory.join(format!("{library}.dll"));
    let import_library = directory.join(format!("{library}.lib"));
    let compiler = cc::Build::new().get_compiler();
    // GNU for x86 exports `DokanInit@0`, but the DLL of the installer has the
    // name `DokanInit`. A program must be able to use both DLLs.
    let decorated = !compiler.is_like_msvc() && variable("CARGO_CFG_TARGET_ARCH") == "x86";
    let exports = directory.join(format!("{library}.def"));
    let mut command: Command = compiler.to_command();
    command
        .args(["-D_WINDLL", "-D_EXPORTING", "-DUNICODE", "-D_UNICODE"])
        .args(["-DWINVER=0x0A00", "-D_WIN32_WINNT=0x0A00"])
        .arg(format!("-I{DRIVER_HEADERS}"));
    if compiler.is_like_msvc() {
        command
            .arg(format!("/Fo{}/", directory.display()))
            .args(sources)
            .args(["/link", "/DLL"])
            .arg(format!("/DEF:{LIBRARY_SOURCES}/dokan.def"))
            .arg(format!("/OUT:{}", dll.display()))
            .arg(format!("/IMPLIB:{}", import_library.display()))
            .args(["advapi32.lib", "shell32.lib", "user32.lib"]);
    } else {
        command
            .arg("-shared")
            .arg("-o")
            .arg(&dll)
            .args(sources)
            .arg(format!("-Wl,--out-implib,{}", import_library.display()));
        if decorated {
            command
                .arg("-Wl,--kill-at")
                .arg(format!("-Wl,--output-def,{}", exports.display()));
        }
    }
    run(&mut command);
    if decorated {
        write_import_library(&compiler, &exports, &dll, &import_library);
    }
    dll
}

/// Write an import library with the symbol `DokanInit@0` for the linker and the
/// name `DokanInit` for the DLL.
///
/// `exports` is the definition file that the linker wrote for the DLL.
fn write_import_library(compiler: &cc::Tool, exports: &Path, dll: &Path, import_library: &Path) {
    // Change `DokanInit = DokanInit@0 @70` to `DokanInit@0 @70`.
    let definitions: String = fs::read_to_string(exports)
        .expect("read the exports of the Dokany DLL")
        .lines()
        .map(|line| line.split_once(" = ").map_or(line, |(_, symbol)| symbol))
        .flat_map(|line| [line, "\n"])
        .collect();
    fs::write(exports, definitions).expect("write the exports of the Dokany DLL");

    let dlltool = compiler
        .to_command()
        .arg("-print-prog-name=dlltool")
        .output()
        .expect("ask the compiler for dlltool");
    let dlltool = String::from_utf8(dlltool.stdout).expect("the path of dlltool is UTF-8");
    let name = dll.file_name().expect("the DLL has a name");
    run(Command::new(dlltool.trim())
        .arg("--kill-at")
        .arg("--input-def")
        .arg(exports)
        .arg("--dllname")
        .arg(name)
        .arg("--output-lib")
        .arg(import_library));
}

/// Run a tool of the C compiler. Cargo shows its output when the script fails.
fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("start {command:?}: {error}"));
    assert!(
        status.success(),
        "the build of the Dokany library failed: {status}"
    );
}
