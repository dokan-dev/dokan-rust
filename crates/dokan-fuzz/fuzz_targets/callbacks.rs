//! Fuzzes the C functions that Dokany calls, with a handler that answers badly.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    dokan::fuzzing::call_callbacks(data);
});

#[cfg(not(fuzzing))]
fn main() {}
