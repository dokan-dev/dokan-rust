# Release

`dokan-sys` and `dokan` have one version. The build metadata names the Dokany version, for example
`0.5.0+dokan231`. crates.io ignores the metadata when it compares versions, so a new Dokany version
also needs a new version number.

## Update Dokany

1. Check out the new tag in the submodule `crates/dokan-sys/src/dokany`.
2. Run `mise run bindings`. It needs LLVM with libclang and the Windows SDK.
3. Compare `dokan.h`, `fileinfo.h` and `public.h` with the last version. Look for new flags, error
   codes and callbacks.
4. Update `DOKAN_VERSION` in `crates/dokan-sys/src/lib.rs`, the metadata in `Cargo.toml`, and the
   version in `appveyor.yml`, `.github/workflows/ci.yml` and `README.md`. The build script and a test
   compare the first two.
5. Search for `WORKAROUND(` in the sources. Each result names a defect of Dokany. Remove the workaround
   if the new version has the fix.

## Check

Use Windows with the Dokany driver of the new version.

1. Set the version in `[workspace.package]` and in the entries of `dokan` and `dokan-sys` in
   `[workspace.dependencies]`.
2. Replace "unreleased" in both changelogs with the date, and update the links at the end. If the
   API breaks, update `MIGRATION.md`.
3. Run `mise run ci`, `mise run msrv`, `mise run memfs` and `mise run package`.
4. Run the test of the timeout, which is slow: `cargo test -p dokan --test driver -- --ignored`.
5. Run the fuzz test for ten minutes: `mise run fuzz -- --seconds 600`.
6. Wait for GitHub Actions and AppVeyor.

## Publish

```text
cargo publish -p dokan-sys --locked
cargo publish -p dokan --locked
```

`dokan` needs `dokan-sys`, so the order matters. Tag the published commit with
`dokan-sys@<version>` and `dokan@<version>`, without the build metadata, for example `dokan@0.5.0`. The
links in the changelogs use these tags. AppVeyor then updates the documentation at
`dokan-dev.github.io`. Check that docs.rs built both crates.
