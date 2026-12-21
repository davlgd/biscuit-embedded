use crate::{
    Error, Result,
    wire::{Fields, once},
};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

mod key;
pub use key::{Algorithms, PublicKey, Trust};

pub const MAX_TOKEN: usize = 8192;
pub const MAX_BLOCKS: usize = 8;

/// The root is chosen by the caller. The unsigned id must match exactly.
#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub key: &'a [u8; 32],
    pub id: Option<u32>,
    pub min_signature_version: u32,
}

impl<'a> Root<'a> {
    /// Accept v0 and v1 signatures, without a key id.
    pub const fn new(key: &'a [u8; 32]) -> Self {
        Self {
            key,
            id: None,
            min_signature_version: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct External<'a, S> {
    key: PublicKey<'a>,
    sig: S,
}

#[derive(Clone, Copy)]
struct Block<'a, S> {
    data: &'a [u8],
    next: PublicKey<'a>,
    sig: S,
    version: u32,
    external: Option<External<'a, S>>,
}

/// Authenticated chain and proof. No Datalog decision has been made.
/// The legacy interface retains fixed-width Ed25519 signatures.
#[must_use]
pub struct Verified<'a, S = &'a [u8; 64]> {
    blocks: [Option<Block<'a, S>>; MAX_BLOCKS],
    count: usize,
    sealed: bool,
    pub(crate) allowed: Algorithms,
}

impl<'a, S: Copy> Verified<'a, S> {
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }
    pub fn block_count(&self) -> usize {
        self.count
    }
    /// One transmitted signature per block. Pass all issuer records to
    /// verify_with, which also handles equivalent ECDSA encodings.
    pub fn revocation_ids(&self) -> impl Iterator<Item = S> + '_ {
        self.blocks.iter().flatten().map(|b| b.sig)
    }
    pub fn payload(&self, index: usize) -> Option<&'a [u8]> {
        self.blocks.get(index)?.as_ref().map(|b| b.data)
    }
    pub fn signer(&self, index: usize) -> Option<PublicKey<'a>> {
        self.blocks.get(index)?.as_ref()?.external.map(|e| e.key)
    }
}
impl<'a> Verified<'a> {
    pub fn external_key(&self, index: usize) -> Option<&'a [u8; 32]> {
        match self.signer(index) {
            Some(PublicKey::Ed25519(k)) => Some(k),
            _ => None,
        }
    }
}

pub(crate) fn public_key(raw: &[u8], allowed: Algorithms) -> Result<PublicKey<'_>> {
    let (mut alg, mut key) = (None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut alg, v.u32()?)?,
            2 => once(&mut key, v.bytes()?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    let key = PublicKey::parse(alg.ok_or(Error::Malformed)?, key.ok_or(Error::Malformed)?)?;
    allowed.check(key)?;
    if key.tag() != 0 && !matches!(key.bytes().first(), Some(2 | 3)) {
        return Err(Error::Key);
    }
    Ok(key)
}

fn external<'a, S: TryFrom<&'a [u8]>>(raw: &'a [u8], trust: Trust<'_>) -> Result<External<'a, S>> {
    let (mut sig, mut key) = (None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut sig, v.bytes()?)?,
            2 => {
                let pk = public_key(v.bytes()?, trust.allowed)?;
                trust.external.check(pk)?;
                once(&mut key, pk)?
            }
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(External {
        key: key.ok_or(Error::Malformed)?,
        sig: sig
            .ok_or(Error::Malformed)?
            .try_into()
            .map_err(|_| Error::Malformed)?,
    })
}

fn parse_block<'a, S: TryFrom<&'a [u8]>>(raw: &'a [u8], trust: Trust<'_>) -> Result<Block<'a, S>> {
    let (mut data, mut next, mut sig, mut ext, mut version) = (None, None, None, None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut data, v.bytes()?)?,
            2 => once(&mut next, public_key(v.bytes()?, trust.allowed)?)?,
            3 => once(
                &mut sig,
                v.bytes()?.try_into().map_err(|_| Error::Malformed)?,
            )?,
            4 => once(&mut ext, external(v.bytes()?, trust)?)?,
            5 => once(&mut version, v.u32()?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(Block {
        data: data.ok_or(Error::Malformed)?,
        next: next.ok_or(Error::Malformed)?,
        sig: sig.ok_or(Error::Malformed)?,
        version: version.unwrap_or(0),
        external: ext,
    })
}

struct Message<'a> {
    scratch: &'a mut [u8],
    len: usize,
}
impl Message<'_> {
    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self.len.checked_add(bytes.len()).ok_or(Error::Scratch)?;
        self.scratch
            .get_mut(self.len..end)
            .ok_or(Error::Scratch)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
    fn check(&mut self, key: PublicKey<'_>, sig: &[u8]) -> Result<()> {
        let result = key.check(&self.scratch[..self.len], sig);
        self.len = 0;
        result
    }
    fn check_block<S: Copy + AsRef<[u8]>>(
        &mut self,
        b: Block<'_, S>,
        key: PublicKey<'_>,
        prev: Option<S>,
    ) -> Result<()> {
        if let Some(ext) = b.external {
            let previous = prev.ok_or(Error::Malformed)?;
            if b.version != 1 {
                return Err(Error::Version);
            }
            self.push(b"\0EXTERNAL\0\0VERSION\0")?;
            self.push(&1u32.to_le_bytes())?;
            self.push(b"\0PAYLOAD\0")?;
            self.push(b.data)?;
            self.push(b"\0PREVSIG\0")?;
            self.push(previous.as_ref())?;
            self.check(ext.key, ext.sig.as_ref())?;
        }
        match b.version {
            0 => {
                self.push(b.data)?;
                self.push(&b.next.tag().to_le_bytes())?;
                self.push(b.next.bytes())?;
            }
            1 => {
                self.push(b"\0BLOCK\0\0VERSION\0")?;
                self.push(&1u32.to_le_bytes())?;
                self.push(b"\0PAYLOAD\0")?;
                self.push(b.data)?;
                self.push(b"\0ALGORITHM\0")?;
                self.push(&b.next.tag().to_le_bytes())?;
                self.push(b"\0NEXTKEY\0")?;
                self.push(b.next.bytes())?;
                if let Some(sig) = prev {
                    self.push(b"\0PREVSIG\0")?;
                    self.push(sig.as_ref())?;
                }
                if let Some(ext) = b.external {
                    self.push(b"\0EXTERNALSIG\0")?;
                    self.push(ext.sig.as_ref())?;
                }
            }
            _ => return Err(Error::Version),
        }
        self.check(key, b.sig.as_ref())
    }
}

/// Check the entire chain and proof against a caller-selected trust anchor.
/// Scratch is overwritten with one signed message at a time. MAX_TOKEN + 256
/// bytes suffice for any supported token. Revocation ids are raw signatures.
/// The returned value is a snapshot of the supplied revocation list.
pub fn verify<'a>(
    token: &'a [u8],
    root: Root<'_>,
    revoked: &[[u8; 64]],
    scratch: &mut [u8],
) -> Result<Verified<'a>> {
    verify_inner(
        token,
        root.into(),
        revoked.len(),
        scratch,
        |_, s: &[u8; 64]| Ok(revoked.contains(s)),
    )
}

/// Authenticate a mixed chain with explicit policy and at most 256 records.
/// All record inputs are borrowed. DER records may be up to 104 bytes.
pub fn verify_with<'a>(
    token: &'a [u8],
    trust: Trust<'_>,
    revoked: &[&[u8]],
    scratch: &mut [u8],
) -> Result<Verified<'a, &'a [u8]>> {
    if revoked.len() > 256 || revoked.iter().any(|id| id.is_empty() || id.len() > 104) {
        return Err(Error::Limit);
    }
    verify_inner(token, trust, revoked.len(), scratch, |key, s| {
        key.revoked(s, revoked)
    })
}

fn verify_inner<'a, S: Copy + AsRef<[u8]> + TryFrom<&'a [u8]>>(
    token: &'a [u8],
    root: Trust<'_>,
    records: usize,
    scratch: &mut [u8],
    revoked: impl Fn(PublicKey<'_>, S) -> Result<bool>,
) -> Result<Verified<'a, S>> {
    root.allowed.check(root.key)?;
    if token.len() > MAX_TOKEN || records > 256 {
        return Err(Error::Limit);
    }
    let mut blocks = [None; MAX_BLOCKS];
    let (mut count, mut id, mut proof) = (1usize, None, None);
    let mut f = Fields(token);
    while let Some((field, v)) = f.next()? {
        match field {
            1 => once(&mut id, v.u32()?)?,
            2 => once(&mut blocks[0], parse_block(v.bytes()?, root)?)?,
            3 => {
                let b = blocks.get_mut(count).ok_or(Error::Limit)?;
                *b = Some(parse_block(v.bytes()?, root)?);
                count += 1;
            }
            4 => once(&mut proof, Fields(v.bytes()?).single()?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    if id != root.id {
        return Err(Error::RootId);
    }
    let proof = proof.ok_or(Error::Malformed)?;
    let mut msg = Message { scratch, len: 0 };
    let mut prev = None;
    let mut key = root.key;
    for block in &blocks[..count] {
        let b = block.ok_or(Error::Malformed)?;
        if b.version < root.min_signature_version {
            return Err(Error::Version);
        }
        msg.check_block(b, key, prev)?;
        if revoked(key, b.sig)? {
            return Err(Error::Revoked);
        }
        key = b.next;
        prev = Some(b.sig);
    }
    match proof {
        (1, v) => key.proof(v.bytes()?)?,
        (2, v) => {
            let last = blocks[count - 1].ok_or(Error::Malformed)?;
            msg.push(last.data)?;
            msg.push(&key.tag().to_le_bytes())?;
            msg.push(key.bytes())?;
            msg.push(last.sig.as_ref())?;
            msg.check(key, v.bytes()?).map_err(|_| Error::Proof)?;
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(Verified {
        blocks,
        count,
        sealed: proof.0 == 2,
        allowed: root.allowed,
    })
}

#[cfg(feature = "attenuation")]
pub(crate) mod attenuation;
