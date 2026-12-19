//! Bounded native inspect and verify utility. No access to secret keys.
#![forbid(unsafe_code)]
use sha2::{Digest, Sha256, Sha512};
use std::{
    env,
    fs::File,
    io::{Read, Seek, SeekFrom},
    process::ExitCode,
};

/// Cap a read from a small object. Does not establish authenticity.
fn bounded(file: File, limit: u64) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(limit + 1).read_to_end(&mut raw).ok()?;
    (raw.len() as u64 <= limit).then_some(raw)
}
/// Verify the public framing and optional origin in bounded memory. No AEAD decryption.
fn process(mut file: File, trust: Option<Vec<u8>>, context: &[u8]) -> Option<usize> {
    let mut first = [0u8; 57];
    file.read_exact(&mut first).ok()?;
    if first[11] & 2 == 0 {
        file.rewind().ok()?;
        let packet = bounded(file, (1 << 24) + 56000)?;
        let f = match trust {
            Some(pk) => xsiar_core::verify(&packet, &[pk], context, false).ok()?,
            None => xsiar_core::parse(&packet).ok()?,
        };
        return Some(f.count);
    }
    if !(2..=32).contains(&first[12]) {
        return None;
    }
    let mut header = first.to_vec();
    header.resize(
        if first[11] & 8 == 0 { 57 } else { 80 } + usize::from(first[12]) * 1632 + 40,
        0,
    );
    file.read_exact(&mut header[57..]).ok()?;
    let (f, mut left) = xsiar_core::stream_frame(&header).ok()?;
    let mut digest = Sha512::new().chain_update(&header);
    if trust.is_some() {
        let mut buf = [0u8; 65536];
        while left != 0 {
            let n = left.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..n]).ok()?;
            digest.update(&buf[..n]);
            left -= n as u64;
        }
    } else {
        file.seek(SeekFrom::Current(left.try_into().ok()?)).ok()?;
    }
    let trailer = bounded(file, 3375)?;
    if trailer.len() != 3375 || trailer[..2] != 3373u16.to_be_bytes() {
        return None;
    }
    if let Some(pk) = trust {
        digest.update(Sha256::digest(context));
        xsiar_core::verify_stream_digest(&header, &[pk], &trailer[2..], &digest.finalize()).ok()?;
    }
    Some(f.count)
}
/// Parse an explicit trust anchor and optional external context. Never discover keys.
fn run() -> Option<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (name, trust, context) = match args.as_slice() {
        [cmd, name] if cmd == "inspect" => (name, None, Vec::new()),
        [cmd, name, opt, path, rest @ ..] if cmd == "verify" && opt == "--trust" => {
            let context = match rest {
                [] => Vec::new(),
                [opt, path] if opt == "--context-file" => bounded(File::open(path).ok()?, 65536)?,
                _ => return None,
            };
            (name, Some(bounded(File::open(path).ok()?, 1984)?), context)
        }
        _ => return None,
    };
    let label = if trust.is_some() {
        "Signed"
    } else {
        "Unverified"
    };
    let count = process(File::open(name).ok()?, trust, &context)?;
    println!("{label}. All {count} recipient keys required.");
    Some(())
}
/// Return a single generic error. No private material is processed.
fn main() -> ExitCode {
    if run().is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("XSIAR operation failed.");
        ExitCode::FAILURE
    }
}
