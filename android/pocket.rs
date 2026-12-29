//! Single-operation worker. Only the operation name appears in argv.
#![forbid(unsafe_code)]
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, aead::{Aead, Payload}};
use std::io::{Read, Write};
use unicode_normalization::UnicodeNormalization;
use xsiar_core::{Identity, Options, SignerKey, open, seal};
use zeroize::Zeroizing;

type Bytes = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, ()>;
const LIMIT: usize = 4 * 1024 * 1024;
const PACKET: usize = 5 * 1024 * 1024;

// Match keystore.py with the standard 64 MiB profile. Never accept a
// file-supplied memory or iteration count on the phone.
fn key_blob(password: &str, signer: bool, source: Option<&[u8]>) -> Result<Bytes> {
    let tag = if signer { b"XS-SIG03" } else { b"XS-KEY03" };
    let size = if signer { 64 } else { 96 };
    let mut head = [0u8; 43];
    let profile = [0, 1, 0, 0, 3, 4, 0];
    let mut seed = Zeroizing::new(vec![0u8; size]);
    if let Some(blob) = source {
        if blob.len() != size + 59 || &blob[..8] != tag || blob[24..31] != profile {
            return Err(());
        }
        head.copy_from_slice(&blob[..43]);
    } else {
        getrandom::fill(&mut head).map_err(|_| ())?;
        head[..8].copy_from_slice(tag);
        head[24..31].copy_from_slice(&profile);
        getrandom::fill(&mut seed).map_err(|_| ())?;
    }
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| ())?;
    let mut scratch = Zeroizing::new(Vec::<Block>::new());
    scratch.try_reserve_exact(params.block_count()).map_err(|_| ())?;
    scratch.resize(params.block_count(), Block::new());
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password.as_bytes(), &head[8..24], &mut key[..], &mut scratch)
        .map_err(|_| ())?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = Nonce::try_from(&head[31..]).map_err(|_| ())?;
    if let Some(blob) = source {
        return cipher.decrypt(&nonce, Payload { msg: &blob[43..], aad: &head })
            .map(Zeroizing::new).map_err(|_| ());
    }
    let ct = cipher.encrypt(&nonce, Payload { msg: &seed, aad: &head }).map_err(|_| ())?;
    let mut out = Zeroizing::new(head.to_vec());
    out.extend(ct);
    Ok(out)
}

fn execute() -> Result<Bytes> {
    let mode = std::env::args().nth(1).ok_or(())?;
    let max = match mode.as_str() {
        "create" => 0,
        "open" => 433 + PACKET,
        "seal" => 433 + LIMIT,
        _ => return Err(()),
    };
    let mut input = std::io::stdin().lock();
    let mut size = [0u8; 4];
    input.read_exact(&mut size).map_err(|_| ())?;
    let n = u32::from_be_bytes(size) as usize;
    if !(1..=4096).contains(&n) { return Err(()); }
    let mut raw = Zeroizing::new(vec![0; n]);
    input.read_exact(&mut raw).map_err(|_| ())?;
    let pw = Zeroizing::new(std::str::from_utf8(&raw).map_err(|_| ())?.nfc().collect::<String>());
    let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
    input.take((max + 1) as u64).read_to_end(&mut buf).map_err(|_| ())?;
    if buf.len() > max { return Err(()); }
    if mode == "create" {
        if pw.trim().chars().count() < 15 { return Err(()); }
        let mut kit = key_blob(&pw, false, None)?;
        kit.extend_from_slice(&key_blob(&pw, false, None)?);
        kit.extend_from_slice(&key_blob(&pw, true, None)?);
        return Ok(kit);
    }
    if buf.len() < 433 { return Err(()); }
    let (kit, data) = buf.split_at(433);
    let a = Identity::try_from(key_blob(&pw, false, Some(&kit[..155]))?.as_slice()).map_err(|_| ())?;
    let b = Identity::try_from(key_blob(&pw, false, Some(&kit[155..310]))?.as_slice()).map_err(|_| ())?;
    let signer = SignerKey::try_from(key_blob(&pw, true, Some(&kit[310..]))?.as_slice()).map_err(|_| ())?;
    let out = if mode == "seal" {
        let opt = Options { suite: 1, record: false, pad: true, context: b"", password: None, unsigned: false };
        seal(data, &[a.public().map_err(|_| ())?, b.public().map_err(|_| ())?], Some(&signer), &opt)
    } else {
        open(data, &[&a, &b], &[signer.public().map_err(|_| ())?], b"", false, None, false)
    }.map(Zeroizing::new).map_err(|_| ())?;
    if out.len() > (if mode == "seal" { PACKET } else { LIMIT }) { return Err(()); }
    Ok(out)
}

fn main() -> std::process::ExitCode {
    match execute().and_then(|bytes| std::io::stdout().lock().write_all(&bytes).map_err(|_| ())) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(()) => std::process::ExitCode::FAILURE,
    }
}
