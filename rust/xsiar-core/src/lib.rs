//! XSIAR reference-compatible signed messages. No filesystem or network access.
#![forbid(unsafe_code)]
use aes_gcm::Aes256Gcm;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use ed25519_dalek as ed;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use libcrux_ml_kem::mlkem1024 as ml;
use ml_dsa::{Keypair, MlDsa65, Signer, Verifier};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type R<T> = Result<T, Error>;
type Id = [u8; 32];
const LIMIT: usize = 1 << 24;
const SIG: usize = 3373;
const MAGIC: &[u8] = b"XSIAR03!\x03";
#[derive(Debug, PartialEq, Eq)]
pub struct Error;
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret<const N: usize>([u8; N]);
pub type Identity = Secret<96>;
pub type SignerKey = Secret<64>;

/// Convert only exact-size seeds. Entropy is the caller's responsibility.
impl<const N: usize> TryFrom<&[u8]> for Secret<N> {
    type Error = Error;
    fn try_from(b: &[u8]) -> R<Self> {
        Ok(Self(arr(b)?))
    }
}
fn arr<const N: usize>(s: &[u8]) -> R<[u8; N]> {
    s.try_into().map_err(|_| Error)
}
fn ensure(ok: bool) -> R<()> {
    ok.then_some(()).ok_or(Error)
}
fn random<const N: usize>() -> R<[u8; N]> {
    let mut x = [0; N];
    getrandom::fill(&mut x).map_err(|_| Error)?;
    Ok(x)
}
fn hash(data: &[u8]) -> Id {
    Sha256::digest(data).into()
}
fn fp(suite: u16, pk: &[u8]) -> Id {
    hash(&[&suite.to_be_bytes()[..], pk].concat())
}

impl Identity {
    /// Derive public halves. No certification.
    pub fn public(&self) -> R<Vec<u8>> {
        let m = ml::generate_key_pair(arr(&self.0[..64])?);
        let x = StaticSecret::from(arr::<32>(&self.0[64..])?);
        Ok([&m.pk()[..], PublicKey::from(&x).as_bytes()].concat())
    }
}

impl SignerKey {
    fn halves(&self) -> R<(ml_dsa::SigningKey<MlDsa65>, ed::SigningKey)> {
        let seed = Zeroizing::new(arr::<32>(&self.0[..32])?);
        Ok((
            ml_dsa::SigningKey::from_seed((&*seed).into()),
            ed::SigningKey::from_bytes(&arr(&self.0[32..])?),
        ))
    }
    /// Derive verification bytes. Does not anchor trust.
    pub fn public(&self) -> R<Vec<u8>> {
        let (d, e) = self.halves()?;
        Ok([
            d.verifying_key().encode().as_slice(),
            e.verifying_key().as_bytes(),
        ]
        .concat())
    }
    fn sign(&self, m: &[u8]) -> R<Vec<u8>> {
        let (d, e) = self.halves()?;
        let sig: ml_dsa::Signature<MlDsa65> = d.try_sign(m).map_err(|_| Error)?;
        Ok([sig.encode().as_slice(), &e.sign(m).to_bytes()].concat())
    }
}
/// Check the two signatures over one statement. No trust discovery.
pub fn verify_pair(pk: &[u8], m: &[u8], sig: &[u8]) -> R<()> {
    ensure(pk.len() == 1984 && sig.len() == SIG)?;
    let edpk = ed::VerifyingKey::from_bytes(&arr(&pk[1952..])?).map_err(|_| Error)?;
    edpk.verify_strict(m, &ed::Signature::from_bytes(&arr(&sig[3309..])?))
        .map_err(|_| Error)?;
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&pk[..1952]).map_err(|_| Error)?;
    let d = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let signature = ml_dsa::Signature::try_from(&sig[..3309]).map_err(|_| Error)?;
    d.verify(m, &signature).map_err(|_| Error)
}

fn derive(secret: &[u8], salt: &Id, info: &[u8]) -> R<Secret<32>> {
    let mut out = Secret([0; 32]);
    Hkdf::<Sha512>::new(Some(salt), secret)
        .expand_multi_info(&[b"XSIAR/v3/", info], &mut out.0)
        .map_err(|_| Error)?;
    Ok(out)
}
fn canonical(x: &Id) -> bool {
    let mut p = [255; 32];
    p[0] = 237;
    p[31] = 127;
    x.iter().rev().cmp(p.iter().rev()).is_lt()
}
fn combine(
    p: &[u8],
    pk: &[u8],
    ct: &[u8],
    m: Secret<32>,
    x: &StaticSecret,
    peer: Id,
) -> R<Secret<32>> {
    ensure(canonical(&peer))?;
    let ss = x.diffie_hellman(&PublicKey::from(peer));
    ensure(ss.was_contributory())?;
    let mut ikm = Secret([0; 64]);
    ikm.0[..32].copy_from_slice(&m.0);
    ikm.0[32..].copy_from_slice(ss.as_bytes());
    derive(&ikm.0, &hash(p), &[b"hybrid", ct, pk].concat())
}
fn encapsulate(p: &[u8], pk: &[u8]) -> R<(Vec<u8>, Secret<32>)> {
    ensure(pk.len() == 1600)?;
    let m = ml::MlKem1024PublicKey::try_from(&pk[..1568]).map_err(|_| Error)?;
    ensure(ml::validate_public_key(&m))?;
    let (ct, s) = ml::encapsulate(&m, random()?);
    let x = StaticSecret::from(random::<32>()?);
    let raw = [&ct.as_slice()[..], PublicKey::from(&x).as_bytes()].concat();
    let secret = combine(p, pk, &raw, Secret(s), &x, arr(&pk[1568..])?)?;
    Ok((raw, secret))
}
fn decapsulate(p: &[u8], sk: &Identity, pk: &[u8], ct: &[u8]) -> R<Secret<32>> {
    ensure(ct.len() == 1600)?;
    let m = ml::generate_key_pair(arr(&sk.0[..64])?);
    let c = ml::MlKem1024Ciphertext::try_from(&ct[..1568]).map_err(|_| Error)?;
    let x = StaticSecret::from(arr::<32>(&sk.0[64..])?);
    combine(
        p,
        pk,
        ct,
        Secret(ml::decapsulate(m.private_key(), &c)),
        &x,
        arr(&ct[1568..])?,
    )
}
fn schedule(z: &[Secret<32>], header: &[u8], password: Option<&str>) -> R<(Secret<32>, Id)> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * (z.len() + 1)));
    for s in z {
        ikm.extend_from_slice(&s.0);
    }
    ensure((header[11] & 8 != 0) == password.is_some())?;
    if let Some(pw) = password {
        ensure(!pw.is_empty() && pw.chars().count() <= 4096)?;
        let mut extra = Secret([0; 32]);
        let params = Params::new(
            u32::from_be_bytes(arr(&header[73..77])?),
            header[77].into(),
            header[78].into(),
            Some(32),
        )
        .map_err(|_| Error)?;
        // Own the scratch space so every initialized block is wiped on return,
        // including error paths. The header parser already bounds memory costs.
        let blocks = params.block_count();
        ensure(blocks <= 262_144)?;
        let mut scratch = Zeroizing::new(Vec::<Block>::new());
        scratch.try_reserve_exact(blocks).map_err(|_| Error)?;
        scratch.resize(blocks, Block::new());
        let password = Zeroizing::new(pw.nfc().collect::<String>());
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password.as_bytes(),
                &header[57..73],
                &mut extra.0,
                scratch.as_mut_slice(),
            )
            .map_err(|_| Error)?;
        ikm.extend_from_slice(&extra.0);
    }
    let salt = hash(header);
    let mut info = b"root".to_vec();
    for r in header[if password.is_some() { 80 } else { 57 }..]
        .as_chunks::<1632>()
        .0
        .iter()
    {
        info.extend_from_slice(&r[..32]);
    }
    let root = derive(&ikm, &salt, &info)?;
    let key = derive(&root.0, &salt, b"payload")?;
    let ck = derive(&root.0, &salt, b"commit")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&ck.0).map_err(|_| Error)?;
    mac.update(b"XSIAR/v3/commitment");
    mac.update(&salt);
    mac.update(&key.0);
    Ok((key, mac.finalize().into_bytes().into()))
}
/// Untrusted metadata. Call verify before relying on it.
pub struct Frame<'a> {
    pub suite: u16,
    pub count: usize,
    pub flags: u8,
    prefix: &'a [u8],
    header: &'a [u8],
    start: &'a [u8],
    body: &'a [u8],
    sig: &'a [u8],
}
/// Check canonical bounds and framing. Does not authenticate.
pub fn parse(raw: &[u8]) -> R<Frame<'_>> {
    ensure(raw.len() >= 57 && raw.starts_with(MAGIC))?;
    let suite = u16::from_be_bytes(arr(&raw[9..11])?);
    let flags = raw[11];
    let count = usize::from(raw[12]);
    ensure(
        matches!(suite, 1 | 2)
            && flags < 32
            && flags & 2 == 0
            && (2..=32).contains(&count)
            && (flags & 4 != 0) == (raw[25..57] != [0; 32]),
    )?;
    let pos = if flags & 8 != 0 { 80 } else { 57 };
    let end = pos + count * 1632;
    ensure(raw.len() >= end + 40)?;
    if pos == 80 {
        ensure(
            (65536..=262144).contains(&u32::from_be_bytes(arr(&raw[73..77])?))
                && (3..=6).contains(&raw[77])
                && (4..=8).contains(&raw[78])
                && raw[79] == 0,
        )?;
    }
    let size =
        usize::try_from(u64::from_be_bytes(arr(&raw[end + 32..end + 40])?)).map_err(|_| Error)?;
    let len = if flags & 4 != 0 { SIG } else { 0 };
    ensure(
        (16..=LIMIT + 16).contains(&size)
            && (flags & 16 == 0 || size >= 272)
            && raw.len() == end + 42 + size + len,
    )?;
    let off = end + 40 + size;
    ensure(usize::from(u16::from_be_bytes(arr(&raw[off..off + 2])?)) == len)?;
    for i in 1..count {
        let at = pos + i * 1632;
        ensure(raw[at - 1632..at - 1600] < raw[at..at + 32])?;
    }
    Ok(Frame {
        suite,
        count,
        flags,
        prefix: &raw[..pos],
        header: &raw[..end],
        start: &raw[..end + 40],
        body: &raw[end + 40..off],
        sig: &raw[off + 2..],
    })
}

fn statement(start: &[u8], body: &[u8], context: &[u8]) -> Vec<u8> {
    let h = Sha512::new()
        .chain_update(start)
        .chain_update(body)
        .chain_update(hash(context))
        .finalize();
    [b"XSIAR/v3/sig", h.as_slice()].concat()
}
/// Verify the sender before key use. No key commitment or payload validation.
pub fn verify<'a>(
    packet: &'a [u8],
    trusted: &[Vec<u8>],
    context: &[u8],
    unsigned: bool,
) -> R<Frame<'a>> {
    let f = parse(packet)?;
    ensure(context.len() <= 65536 && (f.flags & 1 == 0 || !context.is_empty()))?;
    if f.flags & 4 != 0 {
        let pk = trusted
            .iter()
            .find(|pk| hash(pk) == f.header[25..57])
            .ok_or(Error)?;
        verify_pair(pk, &statement(f.start, f.body, context), f.sig)?;
    } else {
        ensure(unsigned)?;
    }
    Ok(f)
}
fn bucket(n: usize) -> usize {
    let e = n.ilog2();
    let mask = (1usize << (e - e.ilog2() - 1)) - 1;
    ((n + mask) & !mask).max(256)
}
fn crypt(
    suite: u16,
    key: &Secret<32>,
    nonce: &[u8],
    msg: &[u8],
    aad: &[u8],
    opening: bool,
) -> R<Vec<u8>> {
    let nonce = chacha20poly1305::Nonce::try_from(nonce).map_err(|_| Error)?;
    let payload = Payload { aad, msg };
    let out = if suite == 1 {
        let a = ChaCha20Poly1305::new((&key.0).into());
        if opening {
            a.decrypt(&nonce, payload)
        } else {
            a.encrypt(&nonce, payload)
        }
    } else {
        let a = Aes256Gcm::new((&key.0).into());
        if opening {
            a.decrypt(&nonce, payload)
        } else {
            a.encrypt(&nonce, payload)
        }
    };
    out.map_err(|_| Error)
}
/// Explicit caller policy. Raw public keys must already pass lifecycle checks.
pub struct Options<'a> {
    pub suite: u16,
    pub record: bool,
    pub pad: bool,
    pub context: &'a [u8],
    pub password: Option<&'a str>,
    pub unsigned: bool,
}
/// Seal one small message. Does not implement public-key distribution.
pub fn seal(
    data: &[u8],
    keys: &[Vec<u8>],
    signer: Option<&SignerKey>,
    opt: &Options<'_>,
) -> R<Vec<u8>> {
    ensure(
        matches!(opt.suite, 1 | 2)
            && (2..=32).contains(&keys.len())
            && data.len() <= LIMIT
            && opt.context.len() <= 65536
            && (!opt.record || (!opt.context.is_empty() && signer.is_some()))
            && (signer.is_some() || opt.unsigned),
    )?;
    let mut padded = Zeroizing::new(Vec::new());
    let msg = if opt.pad {
        let size = bucket(8 + data.len());
        ensure(size <= LIMIT)?;
        padded.reserve_exact(size);
        padded.extend_from_slice(&(data.len() as u64).to_be_bytes());
        padded.extend_from_slice(data);
        padded.resize(size, 0);
        padded.as_slice()
    } else {
        data
    };
    let (mut header, key, commit) = prepare(keys, signer, opt, false)?;
    let nonce = arr::<12>(&header[13..25])?;
    let body = crypt(
        opt.suite,
        &key,
        &nonce,
        msg,
        &[header.as_slice(), opt.context].concat(),
        false,
    )?;
    header.extend_from_slice(&commit);
    header.extend_from_slice(&(body.len() as u64).to_be_bytes());
    let sig = if let Some(s) = signer {
        s.sign(&statement(&header, &body, opt.context))?
    } else {
        Vec::new()
    };
    header.extend_from_slice(&body);
    header.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    header.extend_from_slice(&sig);
    Ok(header)
}
/// Open after both signatures and the commitment pass. No partial return.
pub fn open(
    packet: &[u8],
    keys: &[&Identity],
    trusted: &[Vec<u8>],
    context: &[u8],
    record: bool,
    password: Option<&str>,
    unsigned: bool,
) -> R<Vec<u8>> {
    let f = verify(packet, trusted, context, unsigned)?;
    ensure((f.flags & 1 != 0) == record && (!record || f.flags & 4 != 0) && f.count == keys.len())?;
    let key = opening_key(&f, keys, password)?;
    payload(&f, &key, context)
}
fn payload(f: &Frame<'_>, key: &Secret<32>, context: &[u8]) -> R<Vec<u8>> {
    let mut msg = Zeroizing::new(crypt(
        f.suite,
        key,
        &f.prefix[13..25],
        f.body,
        &[f.header, context].concat(),
        true,
    )?);
    if f.flags & 16 == 0 {
        return Ok(std::mem::take(&mut msg));
    }
    ensure(msg.len() >= 256)?;
    let n = usize::try_from(u64::from_be_bytes(arr(&msg[..8])?)).map_err(|_| Error)?;
    ensure(
        n <= msg.len() - 8 && bucket(n + 8) == msg.len() && msg[n + 8..].iter().all(|b| *b == 0),
    )?;
    Ok(msg[8..8 + n].to_vec())
}

/// Validate the structure and signature of a public recipient bundle.
/// Ownership, exact Unicode policy, expiry and revocation require caller checks.
pub fn parse_bundle(data: &[u8]) -> R<()> {
    ensure((3694 + SIG..=3948 + SIG).contains(&data.len()) && data.starts_with(b"XS-BND03\x01"))?;
    let body = &data[..data.len() - SIG];
    let suite = u16::from_be_bytes(arr(&data[25..27])?);
    ensure(matches!(suite, 1 | 2) && (1..=3).contains(&data[27]))?;
    let created = u64::from_be_bytes(arr(&data[28..36])?);
    let until = u64::from_be_bytes(arr(&data[36..44])?);
    ensure(
        (1..=253402300799).contains(&created)
            && (until == 0 || (until > created && until <= 253402300799)),
    )?;
    let label = std::str::from_utf8(&body[3693..]).map_err(|_| Error)?;
    ensure(
        usize::from(body[3692]) == label.len()
            && label.trim() == label
            && !label.chars().any(char::is_control),
    )?;
    verify_pair(
        &body[1708..3692],
        &[b"XSIAR/v3/bundle", body].concat(),
        &data[body.len()..],
    )?;
    ensure(fp(suite, &body[108..1708]) == body[76..108] && body[44..76] != body[76..108])?;
    let m = ml::MlKem1024PublicKey::try_from(&body[108..1676]).map_err(|_| Error)?;
    ensure(ml::validate_public_key(&m) && canonical(&arr(&body[1676..1708])?))
}

fn prepare(
    keys: &[Vec<u8>],
    signer: Option<&SignerKey>,
    opt: &Options<'_>,
    stream: bool,
) -> R<(Vec<u8>, Secret<32>, Id)> {
    let flags = u8::from(opt.record)
        + 2 * u8::from(stream)
        + 4 * u8::from(signer.is_some())
        + 8 * u8::from(opt.password.is_some())
        + 16 * u8::from(opt.pad);
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&opt.suite.to_be_bytes());
    header.extend_from_slice(&[flags, keys.len() as u8]);
    let nonce = random::<12>()?;
    header.extend_from_slice(&nonce);
    let signer_id = if let Some(s) = signer {
        hash(&s.public()?)
    } else {
        [0; 32]
    };
    header.extend_from_slice(&signer_id);
    if opt.password.is_some() {
        header.extend_from_slice(&random::<16>()?);
        header.extend_from_slice(&[0, 1, 0, 0, 3, 4, 0]);
    }
    let pos = header.len();
    let mut ordered: Vec<_> = keys.iter().map(|pk| (fp(opt.suite, pk), pk)).collect();
    ordered.sort_by_key(|x| x.0);
    ensure(ordered.windows(2).all(|a| a[0].0 != a[1].0))?;
    let mut secrets = Vec::with_capacity(ordered.len());
    for (id, pk) in ordered {
        let (ct, z) = encapsulate(&header[..pos], pk)?;
        header.extend_from_slice(&id);
        header.extend_from_slice(&ct);
        secrets.push(z);
    }
    let (key, commit) = schedule(&secrets, &header, opt.password)?;
    Ok((header, key, commit))
}
fn opening_key(f: &Frame<'_>, keys: &[&Identity], password: Option<&str>) -> R<Secret<32>> {
    let mut ordered = Vec::with_capacity(f.count);
    for k in keys {
        let pk = k.public()?;
        ordered.push((fp(f.suite, &pk), pk, k));
    }
    ordered.sort_by_key(|x| x.0);
    let entries = f.header[f.prefix.len()..].as_chunks::<1632>().0.iter();
    ensure(
        entries
            .clone()
            .zip(&ordered)
            .all(|(r, (id, _, _))| &r[..32] == id),
    )?;
    let mut secrets = Vec::with_capacity(f.count);
    for (r, (_, pk, k)) in entries.zip(ordered) {
        secrets.push(decapsulate(f.prefix, k, &pk, &r[32..])?);
    }
    let (key, commit) = schedule(&secrets, f.header, password)?;
    ensure(bool::from(
        commit.ct_eq(&f.start[f.header.len()..f.header.len() + 32]),
    ))?;
    Ok(key)
}
/// Sequential cryptographic state. The caller stages ciphertext and authenticates
/// the signed transcript before opening. This state never returns the payload key.
pub struct Chunks {
    key: Secret<32>,
    suite: u16,
    nonce: [u8; 12],
    counter: u64,
    aad: Vec<u8>,
    remaining: u64,
    opening: bool,
}
/// Validate a signed stream prefix and its size. No signature trust is inferred.
pub fn stream_frame(start: &[u8]) -> R<(Frame<'_>, u64)> {
    ensure(
        start.len() >= 57
            && start.starts_with(MAGIC)
            && start[11] & 7 == 6
            && start[11] < 32
            && start[25..57] != [0; 32],
    )?;
    let count = usize::from(start[12]);
    let suite = u16::from_be_bytes(arr(&start[9..11])?);
    let pos = if start[11] & 8 != 0 { 80 } else { 57 };
    let end = pos + 1632 * count;
    ensure((2..=32).contains(&count) && matches!(suite, 1 | 2) && start.len() == end + 40)?;
    if pos == 80 {
        ensure(
            (65536..=262144).contains(&u32::from_be_bytes(arr(&start[73..77])?))
                && (3..=6).contains(&start[77])
                && (4..=8).contains(&start[78])
                && start[79] == 0,
        )?;
    }
    for i in 1..count {
        let at = pos + i * 1632;
        ensure(start[at - 1632..at - 1600] < start[at..at + 32])?;
    }
    let frame = Frame {
        suite,
        count,
        flags: start[11],
        prefix: &start[..pos],
        header: &start[..end],
        start,
        body: &[],
        sig: &[],
    };

    let len = u64::from_be_bytes(arr(&start[end + 32..])?);
    validate_stream_size(frame.flags, len)?;
    Ok((frame, len))
}
/// Require a unique chunk layout. Actual padding is checked after decryption.
fn validate_stream_size(flags: u8, len: u64) -> R<()> {
    ensure((16..=65552u64 * (1 << 32)).contains(&len))?;
    let tail = (len - 1) % 65552 + 1;
    if flags & 16 != 0 {
        ensure(tail >= 272 || (tail == 24 && len > 65552))
    } else {
        ensure(len == 16 || tail > 16)
    }
}
/// Bind a streaming digest to its trusted signer. The caller must compute the exact transcript.
pub fn verify_stream_digest(
    start: &[u8],
    trusted: &[Vec<u8>],
    signature: &[u8],
    digest: &[u8],
) -> R<()> {
    stream_frame(start)?;
    ensure(digest.len() == 64)?;
    let pk = trusted
        .iter()
        .find(|pk| hash(pk) == start[25..57])
        .ok_or(Error)?;
    verify_pair(pk, &[b"XSIAR/v3/sig", digest].concat(), signature)?;

    Ok(())
}

impl Chunks {
    fn make(key: Secret<32>, header: &[u8], context: &[u8], len: u64, opening: bool) -> R<Self> {
        validate_stream_size(header[11], len)?;
        ensure(context.len() <= 65536)?;
        Ok(Self {
            key,
            suite: u16::from_be_bytes(arr(&header[9..11])?),
            nonce: arr(&header[13..25])?,
            counter: 0,
            aad: [header, context, &[0]].concat(),
            remaining: len,
            opening,
        })
    }
    /// Create the signed-stream header. The caller signs after the final block.
    pub fn begin(
        keys: &[Vec<u8>],
        signer: &SignerKey,
        opt: &Options<'_>,
        len: u64,
    ) -> R<(Vec<u8>, Self)> {
        ensure(
            !opt.record
                && !opt.unsigned
                && (2..=32).contains(&keys.len())
                && matches!(opt.suite, 1 | 2),
        )?;
        let (mut header, key, commit) = prepare(keys, Some(signer), opt, true)?;
        let state = Self::make(key, &header, opt.context, len, false)?;
        header.extend_from_slice(&commit);
        header.extend_from_slice(&len.to_be_bytes());
        Ok((header, state))
    }
    /// Authenticate the signature of a caller-computed transcript, then derive the stream key.
    /// The file adapter must supply an immutable snapshot and its exact digest.
    pub fn verified(
        start: &[u8],
        identities: &[&Identity],
        trusted: &[Vec<u8>],
        context: &[u8],
        pw: Option<&str>,
        signature: &[u8],
        digest: &[u8],
    ) -> R<Self> {
        let (frame, len) = stream_frame(start)?;
        verify_stream_digest(start, trusted, signature, digest)?;
        ensure(identities.len() == frame.count)?;
        let key = opening_key(&frame, identities, pw)?;
        Self::make(key, frame.header, context, len, true)
    }
    /// Process the next block once. Block order is internal, including the final flag.
    pub fn step(&mut self, data: &[u8]) -> R<Vec<u8>> {
        let length = self.remaining.min(65552);
        ensure(length >= 16 && data.len() as u64 == length - if self.opening { 0 } else { 16 })?;
        self.remaining -= length;
        let n = (u128::from_be_bytes(
            [&[0; 4][..], &self.nonce]
                .concat()
                .try_into()
                .map_err(|_| Error)?,
        ) ^ u128::from(self.counter))
        .to_be_bytes();
        self.counter += 1;
        *self.aad.last_mut().ok_or(Error)? = u8::from(self.remaining == 0);
        let result = crypt(
            self.suite,
            &self.key,
            &n[4..],
            data,
            &self.aad,
            self.opening,
        );
        if result.is_err() {
            self.remaining = 0;
        }
        result
    }
}

/// Export one contribution to an independently authenticated combiner.
/// This requires a signed small file. No private identity is exported.
pub fn contribute(
    packet: &[u8],
    sk: &Identity,
    destination: &[u8],
    trusted: &[Vec<u8>],
    context: &[u8],
) -> R<Vec<u8>> {
    let f = verify(packet, trusted, context, false)?;
    ensure(f.flags & 3 == 0 && destination.len() == 1600)?;
    let pk = sk.public()?;
    let id = fp(f.suite, &pk);
    let r = f.header[f.prefix.len()..]
        .as_chunks::<1632>()
        .0
        .iter()
        .find(|r| r[..32] == id)
        .ok_or(Error)?;
    let z = decapsulate(f.prefix, sk, &pk, &r[32..])?;
    let nonce = random::<12>()?;
    let mut h = [
        b"XS-CTR03".as_slice(),
        &hash(packet),
        &id,
        &fp(f.suite, destination),
        &nonce,
    ]
    .concat();
    let (ct, ss) = encapsulate(&h, destination)?;
    let k = derive(&ss.0, &hash(&h), b"contribution")?;
    h.extend_from_slice(&ct);
    let encrypted = crypt(1, &k, &nonce, &z.0, &h, false)?;
    h.extend_from_slice(&encrypted);
    Ok(h)
}
/// Combine the exact signed set. All shared secrets exist briefly in this process.
pub fn combine_contributions(
    packet: &[u8],
    blobs: &[Vec<u8>],
    sk: &Identity,
    trusted: &[Vec<u8>],
    context: &[u8],
    password: Option<&str>,
) -> R<Vec<u8>> {
    let f = verify(packet, trusted, context, false)?;
    ensure(f.flags & 3 == 0 && blobs.len() == f.count && blobs.iter().all(|b| b.len() == 1764))?;
    let pk = sk.public()?;
    let dest = fp(f.suite, &pk);
    let mut ordered: Vec<_> = blobs.iter().collect();
    ordered.sort_by(|a, b| a[40..72].cmp(&b[40..72]));
    let mut secrets = Vec::with_capacity(f.count);
    let packet_hash = hash(packet);
    for (r, b) in f.header[f.prefix.len()..]
        .as_chunks::<1632>()
        .0
        .iter()
        .zip(ordered)
    {
        ensure(
            &b[..8] == b"XS-CTR03"
                && b[8..40] == packet_hash
                && r[..32] == b[40..72]
                && b[72..104] == dest,
        )?;
        let ss = decapsulate(&b[..116], sk, &pk, &b[116..1716])?;
        let k = derive(&ss.0, &hash(&b[..116]), b"contribution")?;
        let z = Zeroizing::new(crypt(1, &k, &b[104..116], &b[1716..], &b[..1716], true)?);
        secrets.push(Secret(arr(&z)?));
    }
    let (key, commit) = schedule(&secrets, f.header, password)?;
    ensure(bool::from(
        commit.ct_eq(&f.start[f.header.len()..f.header.len() + 32]),
    ))?;
    payload(&f, &key, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() -> R<()> {
        let a = Identity::try_from(&[1; 96][..])?;
        let b = Identity::try_from(&[2; 96][..])?;
        let s = SignerKey::try_from(&[3; 64][..])?;
        for suite in [1, 2] {
            let opt = Options {
                suite,
                record: false,
                pad: true,
                context: b"c",
                password: None,
                unsigned: false,
            };
            let mut packet = seal(b"sample", &[a.public()?, b.public()?], Some(&s), &opt)?;
            let trust = [s.public()?];
            assert_eq!(
                open(&packet, &[&b, &a], &trust, b"c", false, None, false)?,
                b"sample"
            );
            assert!(open(&packet, &[&a], &trust, b"c", false, None, false).is_err());
            packet[100] ^= 1;
            assert!(open(&packet, &[&a, &b], &trust, b"c", false, None, false).is_err());
        }
        Ok(())
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    /// Check canonical lengths and limits. This never allocates a large payload.
    #[test]
    fn lengths() {
        for n in [
            0,
            1,
            15,
            65552 + 1,
            65552 + 16,
            65552u64 * (1 << 32) + 1,
            u64::MAX,
        ] {
            assert!(validate_stream_size(6, n).is_err());
        }
        for n in [16, 17, 65552, 65552 + 17, 65552u64 * (1 << 32)] {
            assert!(validate_stream_size(6, n).is_ok());
        }
        for n in [16, 24, 271, 65552 + 25] {
            assert!(validate_stream_size(22, n).is_err());
        }
        for n in [272, 65552, 65552 + 24, 65552u64 * (1 << 32)] {
            assert!(validate_stream_size(22, n).is_ok());
        }
    }
}
