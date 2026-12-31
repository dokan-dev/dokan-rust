# dokan-fuzz

Fuzz tests for the functions of `dokan` that take arbitrary values:

- the conversion of the flags of a create request, `CreateDisposition` and `NtStatus`
- the comparison of a UTF-16 name with a pattern in the native library

`src/lib.rs` holds the checks. Two engines call them.

Bolero runs them as normal tests on stable Rust. Each test takes one second. Set
`BOLERO_RANDOM_TEST_TIME_MS` for a longer run. A failure prints `BOLERO_RANDOM_SEED`. Set that
variable to repeat the case.

```text
cargo test -p dokan-fuzz --test properties
```

`cargo fuzz` runs them with libFuzzer. It needs nightly Rust and the sanitizer runtime of LLVM. The
release profile uses LTO, which does not work with the sanitizer:

```powershell
$env:CARGO_PROFILE_RELEASE_LTO = "false"
cargo +nightly fuzz run --fuzz-dir crates/dokan-fuzz api-inputs
cargo +nightly fuzz run --fuzz-dir crates/dokan-fuzz name-expression
```

Git ignores the crashes and the corpus. Add a normal test for each defect that a run finds.
