//! Bounded native inspect and verify utility. Key operations remain in the front end.
#![forbid(unsafe_code)]
use std::{env, fs::File, io::Read, process::ExitCode};
fn read(name: &str, limit: u64) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(name)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut raw)
        .ok()?;
    (raw.len() as u64 <= limit).then_some(raw)
}
fn run() -> Option<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let packet = read(args.get(1)?, (1 << 24) + 56000)?;
    let (f, label) = match args.as_slice() {
        [cmd, _] if cmd == "inspect" => (xsiar_core::parse(&packet).ok()?, "Unverified"),
        [cmd, _, flag, key] if cmd == "verify" && flag == "--trust" => (
            xsiar_core::verify(&packet, &[read(key, 1984)?], b"", false).ok()?,
            "Signed",
        ),
        _ => return None,
    };
    println!("{label}. All {} recipient keys required.", f.count);
    Some(())
}
fn main() -> ExitCode {
    if run().is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("XSIAR operation failed.");
        ExitCode::FAILURE
    }
}
