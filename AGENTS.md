# Rules for a change

These rules apply to each person and each agent that changes this repository.

## Crates

- `crates/dokan`: the safe API. Its public API shows no type of `dokan-sys`. The modules are private,
  and `lib.rs` names each public item one time.
- `crates/dokan-sys`: the raw declarations and the build of the native library. It has no
  dependency at run time.
- `scripts/write_bindings.py`: makes `bindings.rs` and `constants.rs` of `dokan-sys` from the C headers
  with bindgen. Run it with `mise run bindings`. Do not write a declaration by hand. CI compares the
  files with the headers.
- `crates/dokan-fuzz`: the fuzz test. It calls the C functions of `callbacks` with generated input. The
  code is in `crates/dokan/src/fuzzing.rs`, which only `cargo fuzz` compiles.
- `crates/dokan-sys/src/dokany`: the Dokany sources, a Git submodule. Do not change them here.
  Report a defect to [dokan-dev/dokany](https://github.com/dokan-dev/dokany). If this repository must
  avoid the defect, mark the code with `WORKAROUND(dokan-dev/dokany#<issue>)`.

## Checks

`mise run lint` runs the format check, Clippy and the workspace policy. The hooks of `prek.toml` run
the same commands before a push. `mise run ci` runs each check. Run it before a merge, on a system
with the Dokany driver if possible. Without the driver, the driver tests print a message and pass,
unless `DOKAN_REQUIRE_DRIVER=1` is set. CI sets it.

`mise run fuzz` runs the fuzz test. CI runs it for some minutes with the corpus of the last run. If it
fails, it prints the file with the input. Run that input again with
`python scripts/fuzz.py callbacks --input PATH`, and add a test for the defect.

## Compatibility

- The oldest supported Rust version is `rust-version` in `Cargo.toml`. CI checks it. Raise it only
  for a clear benefit, and state that in the changelog.
- The crates support MSVC and GNU for x86 and x64, and MSVC for ARM64. CI runs the driver tests on
  each of them.
- docs.rs builds on Linux without a C toolchain for Windows. The build script does nothing there.
- The lints of the workspace are warnings. Only the checks pass `-D warnings`, so that a new lint
  does not break the build of a dependent.

## Unsafe code

- Put `#[expect(unsafe_code, reason = "...")]` on the smallest item, and a `// SAFETY:` comment with
  the reason above each unsafe block. Read the C sources before you write the reason.
- `crates/dokan/src/callbacks.rs` states what Dokany guarantees for a callback. Each unsafe block
  there relies on that list.
- A `BOOL` from C is true for each value that is not zero. Do not compare it with 1.
- The driver and other programs choose the input of a callback. Bad input is an error, not a panic.
  When you add a callback, add it to the fuzz test too.
- A panic must not reach C code. Each callback runs below `callbacks::guard::status`.
- An output buffer of Dokany can be uninitialized. Fill it before you make a slice.
- The tests of `callbacks` need no driver, so Miri can run them:
  `MIRIFLAGS=-Zmiri-permissive-provenance cargo +nightly miri test -p dokan --lib callbacks`

## Style

- Use the default format of rustfmt, LF line endings, and at most 1,000 lines for a file.
- Put module `foo` in `foo.rs` and its parts in `foo/`. Do not use `mod.rs`, and do not put a part
  in a sibling `foo_bar.rs`. Name a module for its topic, not `types`, `data` or `utils`.
- Name a program, test or example in kebab case.
- Avoid a new dependency. Declare each one in `[workspace.dependencies]`. Name each item of a re-export.
- Use `#[expect]` with a reason, not `#[allow]`.
- Write short sentences in simple English. A comment gives a reason, not the history of a change.
- Add a test for each defect. The test must fail before the fix.
- Describe each change that a user sees in the changelog of the crate, and add a break of the API to
  `MIGRATION.md`.
