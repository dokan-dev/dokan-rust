# dokan-fuzz

A fuzz test that takes the part of Dokany. It calls each C function that `dokan` gives to Dokany, with
generated input and a handler that answers badly, under the AddressSanitizer. The code is in
[`fuzzing.rs`](../dokan/src/fuzzing.rs), because it needs the private items of `dokan`.

```text
mise run fuzz -- --seconds 60
```

The test needs Windows for x64, nightly Rust, `cargo-fuzz`, and the component "C++ AddressSanitizer" of
Visual Studio. To run a failure again:

```text
python scripts/fuzz.py callbacks --input PATH
```
