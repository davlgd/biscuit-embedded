//! Sealed child tokens. No issuer key and no delegation secret in the output.
use super::*;
use ed25519_dalek::Signer;

// Encoded by biscuit-auth 7.0.0 from check if operation("read");
// version 3 and only the standard symbols query=27, operation=3, read=0.
const READ: &[u8; 18] = &[
    24, 3, 50, 14, 10, 12, 10, 2, 8, 27, 18, 6, 8, 3, 18, 2, 24, 0,
];
const OPEN: usize = 36;
const CHILD: usize = 128 + 68;

/// Verify an open first-party Ed25519 chain and append a signed v1 check
/// for operation("read"). The application must be the sole source of operation
/// facts (including derived facts). No trusted root id or third party is supported.
/// Verify and authorize the result separately before using it.
///
/// Provide a fresh independent 32-byte cryptographically random seed for each
/// seal. The caller must erase it and protect the parent and scratch buffer.
/// Only the returned slice is usable. Storage must fit the input plus 160 bytes.
pub fn seal_for_read<'out>(
    parent: &[u8],
    root: Root<'_>,
    revoked: &[[u8; 64]],
    fresh: &[u8; 32],
    scratch: &mut [u8],
    output: &'out mut [u8],
) -> Result<&'out [u8]> {
    if root.id.is_some() {
        return Err(Error::RootId);
    }
    let chain = verify(parent, root, revoked, scratch)?;
    if chain.sealed || chain.blocks.iter().flatten().any(|b| b.external.is_some()) {
        return Err(Error::Unsupported);
    }
    if chain.count >= MAX_BLOCKS {
        return Err(Error::Limit);
    }
    let split = parent.len().checked_sub(OPEN).ok_or(Error::Proof)?;
    let (prefix, proof) = parent.split_at(split);
    if !proof.starts_with(&[34, 34, 10, 32]) {
        return Err(Error::Proof);
    }
    // Require an exact top-level boundary. No proof can be copied into a child.
    let mut fields = Fields(prefix);
    for n in 0..chain.count {
        let (tag, _) = fields.next()?.ok_or(Error::Malformed)?;
        if tag != if n == 0 { 2 } else { 3 } {
            return Err(Error::Unsupported);
        }
    }
    if fields.next()?.is_some() {
        return Err(Error::Malformed);
    }
    let len = split + CHILD; // parent.len() <= MAX_TOKEN
    if len > MAX_TOKEN {
        return Err(Error::Limit);
    }
    let dest = output.get_mut(..len).ok_or(Error::Scratch)?;
    let seed: &[u8; 32] = proof[4..].try_into().map_err(|_| Error::Proof)?;
    let previous = chain.revocation_ids().last().ok_or(Error::Proof)?;
    let ephemeral = SigningKey::from_bytes(fresh);
    let public = ephemeral.verifying_key().to_bytes();
    if public == *root.key
        || chain
            .blocks
            .iter()
            .flatten()
            .any(|b| b.next == PublicKey::Ed25519(&public))
    {
        return Err(Error::Key);
    }
    let mut msg = Message { scratch, len: 0 };
    for part in [
        b"\0BLOCK\0\0VERSION\0".as_slice(),
        &1u32.to_le_bytes(),
        b"\0PAYLOAD\0",
        READ,
        b"\0ALGORITHM\0",
        &[0; 4],
        b"\0NEXTKEY\0",
        &public,
        b"\0PREVSIG\0",
        previous,
    ] {
        msg.push(part)?;
    }
    let signature = SigningKey::from_bytes(seed)
        .sign(&msg.scratch[..msg.len])
        .to_bytes();
    if revoked.contains(&signature) {
        return Err(Error::Revoked);
    }
    msg.len = 0;
    for part in [READ.as_slice(), &[0; 4], &public, &signature] {
        msg.push(part)?;
    }
    let seal = ephemeral.sign(&msg.scratch[..msg.len]).to_bytes();

    // Fixed-size SignedBlock (126 bytes) followed by Proof.finalSignature.
    let result = (|| {
        let mut encoded = Message {
            scratch: dest,
            len: 0,
        };
        for part in [
            prefix,
            &[26, 126, 10, 18],
            READ,
            &[18, 36, 8, 0, 18, 32],
            &public,
            &[26, 64],
            &signature,
            &[40, 1, 34, 66, 18, 64],
            &seal,
        ] {
            encoded.push(part)?;
        }
        if encoded.len != len {
            return Err(Error::Malformed);
        }
        let child = verify(dest, root, revoked, scratch)?;
        if !child.sealed || child.count != chain.count + 1 {
            return Err(Error::Proof);
        }
        Ok(())
    })();
    if let Err(e) = result {
        dest.fill(0);
        return Err(e);
    }
    Ok(dest)
}
