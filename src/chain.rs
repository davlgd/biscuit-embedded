use crate::{
    Error, Result,
    wire::{Fields, once},
};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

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
struct External<'a> {
    key: &'a [u8; 32],
    sig: &'a [u8; 64],
}

#[derive(Clone, Copy)]
struct Block<'a> {
    data: &'a [u8],
    next: &'a [u8; 32],
    sig: &'a [u8; 64],
    version: u32,
    external: Option<External<'a>>,
}

/// The signatures and proof have been checked. No Datalog decision has been made.
#[must_use]
pub struct Verified<'a> {
    blocks: [Option<Block<'a>>; MAX_BLOCKS],
    count: usize,
    sealed: bool,
}

impl<'a> Verified<'a> {
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }
    pub fn block_count(&self) -> usize {
        self.count
    }
    pub fn revocation_ids(&self) -> impl Iterator<Item = &'a [u8; 64]> + '_ {
        self.blocks.iter().flatten().map(|b| b.sig)
    }
    /// Borrow the authenticated payload. Its contents still need decoding.
    pub fn payload(&self, index: usize) -> Option<&'a [u8]> {
        self.blocks.get(index)?.as_ref().map(|b| b.data)
    }
    pub fn external_key(&self, index: usize) -> Option<&'a [u8; 32]> {
        self.blocks.get(index)?.as_ref()?.external.map(|e| e.key)
    }
}

pub(crate) fn public_key(raw: &[u8]) -> Result<&[u8; 32]> {
    let (mut alg, mut key) = (None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut alg, v.u32()?)?,
            2 => once(&mut key, v.bytes()?)?,
            _ => return Err(Error::Unsupported),
        }
    }
    if alg.ok_or(Error::Malformed)? != 0 {
        return Err(Error::Algorithm);
    }
    key.ok_or(Error::Malformed)?
        .try_into()
        .map_err(|_| Error::Key)
}

fn external(raw: &[u8]) -> Result<External<'_>> {
    let (mut sig, mut key) = (None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut sig, v.bytes()?)?,
            2 => once(&mut key, public_key(v.bytes()?)?)?,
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

fn parse_block(raw: &[u8]) -> Result<Block<'_>> {
    let (mut data, mut next, mut sig, mut ext, mut version) = (None, None, None, None, None);
    let mut f = Fields(raw);
    while let Some((id, v)) = f.next()? {
        match id {
            1 => once(&mut data, v.bytes()?)?,
            2 => once(&mut next, public_key(v.bytes()?)?)?,
            3 => once(&mut sig, v.array()?)?,
            4 => once(&mut ext, external(v.bytes()?)?)?,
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
    fn check(&mut self, key: &[u8; 32], sig: &[u8; 64]) -> Result<()> {
        let pk = VerifyingKey::from_bytes(key).map_err(|_| Error::Key)?;
        let result = pk.verify_strict(&self.scratch[..self.len], &Signature::from_bytes(sig));
        self.len = 0;
        result.map_err(|_| Error::Signature)
    }
    fn check_block(&mut self, b: Block<'_>, key: &[u8; 32], prev: Option<&[u8; 64]>) -> Result<()> {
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
            self.push(previous)?;
            self.check(ext.key, ext.sig)?;
        }
        match b.version {
            0 => {
                self.push(b.data)?;
                self.push(&[0; 4])?;
                self.push(b.next)?;
            }
            1 => {
                self.push(b"\0BLOCK\0\0VERSION\0")?;
                self.push(&1u32.to_le_bytes())?;
                self.push(b"\0PAYLOAD\0")?;
                self.push(b.data)?;
                self.push(b"\0ALGORITHM\0")?;
                self.push(&[0; 4])?;
                self.push(b"\0NEXTKEY\0")?;
                self.push(b.next)?;
                if let Some(sig) = prev {
                    self.push(b"\0PREVSIG\0")?;
                    self.push(sig)?;
                }
                if let Some(ext) = b.external {
                    self.push(b"\0EXTERNALSIG\0")?;
                    self.push(ext.sig)?;
                }
            }
            _ => return Err(Error::Version),
        }
        self.check(key, b.sig)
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
    if token.len() > MAX_TOKEN || revoked.len() > 256 {
        return Err(Error::Limit);
    }
    let mut blocks = [None; MAX_BLOCKS];
    let (mut count, mut id, mut proof) = (1usize, None, None);
    let mut f = Fields(token);
    while let Some((field, v)) = f.next()? {
        match field {
            1 => once(&mut id, v.u32()?)?,
            2 => once(&mut blocks[0], parse_block(v.bytes()?)?)?,
            3 => {
                let b = blocks.get_mut(count).ok_or(Error::Limit)?;
                *b = Some(parse_block(v.bytes()?)?);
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
        if revoked.contains(b.sig) {
            return Err(Error::Revoked);
        }
        key = b.next;
        prev = Some(b.sig);
    }
    match proof {
        (1, v) => {
            let sk = SigningKey::from_bytes(v.array()?);
            if sk.verifying_key().as_bytes() != key {
                return Err(Error::Proof);
            }
        }
        (2, v) => {
            let last = blocks[count - 1].ok_or(Error::Malformed)?;
            msg.push(last.data)?;
            msg.push(&[0; 4])?;
            msg.push(key)?;
            msg.push(last.sig)?;
            msg.check(key, v.array()?).map_err(|_| Error::Proof)?;
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(Verified {
        blocks,
        count,
        sealed: proof.0 == 2,
    })
}

#[cfg(feature = "attenuation")]
pub(crate) mod attenuation;
