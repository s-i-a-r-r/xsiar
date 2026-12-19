#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = xsiar_core::parse(data);
    let _ = xsiar_core::stream_frame(data);
});
