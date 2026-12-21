use super::*;

/// Explicit algorithm allowlist. Only compiled algorithms can be selected.
#[derive(Clone, Copy)]
pub struct Algorithms(u8);

impl Algorithms {
    pub const NONE: Self = Self(0);
    pub const ED25519: Self = Self(1);
    #[cfg(feature = "p256")]
    pub const P256: Self = Self(2);
    #[cfg(feature = "p384")]
    pub const P384: Self = Self(4);
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub(super) fn check(self, key: PublicKey<'_>) -> Result<()> {
        if self.0 & (1 << key.tag()) == 0 {
            Err(Error::Algorithm)
        } else {
            Ok(())
        }
    }
}

/// A trusted root and independent restrictions on third-party signatures.
/// The global allowlist must also permit every external signer.
#[derive(Clone, Copy)]
pub struct Trust<'a> {
    pub key: PublicKey<'a>,
    pub id: Option<u32>,
    pub min_signature_version: u32,
    pub allowed: Algorithms,
    pub external: Algorithms,
}

impl<'a> From<Root<'a>> for Trust<'a> {
    fn from(root: Root<'a>) -> Self {
        Self {
            key: PublicKey::Ed25519(root.key),
            id: root.id,
            min_signature_version: root.min_signature_version,
            allowed: Algorithms::ED25519,
            external: Algorithms::ED25519,
        }
    }
}

/// Borrowed wire keys. ECDSA requires compressed SEC1 encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PublicKey<'a> {
    Ed25519(&'a [u8; 32]),
    #[cfg(feature = "p256")]
    P256(&'a [u8; 33]),
    #[cfg(feature = "p384")]
    P384(&'a [u8; 49]),
}

#[cfg(any(feature = "p256", feature = "p384"))]
macro_rules! curve {
    ($name:ident, $size:literal) => {
        mod $name {
            use super::*;
            use ::$name::{
                SecretKey,
                ecdsa::{Signature, VerifyingKey, signature::Verifier},
                elliptic_curve::sec1::ToSec1Point,
            };
            fn parse(sig: &[u8]) -> Result<Signature> {
                if !(8..=2 * $size + 8).contains(&sig.len()) {
                    return Err(Error::Signature);
                }
                let parsed = Signature::from_der(sig).map_err(|_| Error::Signature)?;
                if parsed.to_der().as_bytes() != sig {
                    return Err(Error::Signature);
                }
                Ok(parsed)
            }
            pub(super) fn check(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
                let pk = VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::Key)?;
                pk.verify(msg, &parse(sig)?).map_err(|_| Error::Signature)
            }
            pub(super) fn proof(key: &[u8], secret: &[u8]) -> Result<()> {
                if secret.len() != $size {
                    return Err(Error::Proof);
                }
                let sk = SecretKey::from_slice(secret).map_err(|_| Error::Proof)?;
                if sk.public_key().to_sec1_point(true).as_bytes() == key {
                    Ok(())
                } else {
                    Err(Error::Proof)
                }
            }
            pub(super) fn revoked(sig: &[u8], records: &[&[u8]]) -> Result<bool> {
                let normalized = parse(sig)?.normalize_s();
                Ok(records
                    .iter()
                    .any(|id| parse(id).is_ok_and(|s| s.normalize_s() == normalized)))
            }
        }
    };
}
#[cfg(feature = "p256")]
curve!(p256, 32);
#[cfg(feature = "p384")]
curve!(p384, 48);

impl<'a> PublicKey<'a> {
    pub(super) fn parse(alg: u32, key: &'a [u8]) -> Result<Self> {
        match alg {
            0 => Ok(Self::Ed25519(key.try_into().map_err(|_| Error::Key)?)),
            #[cfg(feature = "p256")]
            1 => Ok(Self::P256(key.try_into().map_err(|_| Error::Key)?)),
            #[cfg(feature = "p384")]
            2 => Ok(Self::P384(key.try_into().map_err(|_| Error::Key)?)),
            _ => Err(Error::Algorithm),
        }
    }
    pub(super) fn tag(self) -> u32 {
        match self {
            Self::Ed25519(_) => 0,
            #[cfg(feature = "p256")]
            Self::P256(_) => 1,
            #[cfg(feature = "p384")]
            Self::P384(_) => 2,
        }
    }
    pub(super) fn bytes(self) -> &'a [u8] {
        match self {
            Self::Ed25519(k) => k,
            #[cfg(feature = "p256")]
            Self::P256(k) => k,
            #[cfg(feature = "p384")]
            Self::P384(k) => k,
        }
    }
    pub(super) fn check(self, msg: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            Self::Ed25519(k) => {
                let pk = VerifyingKey::from_bytes(k).map_err(|_| Error::Key)?;
                let sig = Signature::from_slice(sig).map_err(|_| Error::Malformed)?;
                pk.verify_strict(msg, &sig).map_err(|_| Error::Signature)
            }
            #[cfg(feature = "p256")]
            Self::P256(k) => p256::check(k, msg, sig),
            #[cfg(feature = "p384")]
            Self::P384(k) => p384::check(k, msg, sig),
        }
    }
    pub(super) fn proof(self, secret: &[u8]) -> Result<()> {
        match self {
            Self::Ed25519(k) => {
                let sk = SigningKey::from_bytes(secret.try_into().map_err(|_| Error::Malformed)?);
                if sk.verifying_key().as_bytes() == k {
                    Ok(())
                } else {
                    Err(Error::Proof)
                }
            }
            #[cfg(feature = "p256")]
            Self::P256(k) => p256::proof(k, secret),
            #[cfg(feature = "p384")]
            Self::P384(k) => p384::proof(k, secret),
        }
    }
    pub(super) fn revoked(self, sig: &[u8], records: &[&[u8]]) -> Result<bool> {
        if records.is_empty() {
            return Ok(false);
        }
        match self {
            Self::Ed25519(_) => Ok(records.contains(&sig)),
            #[cfg(feature = "p256")]
            Self::P256(_) => p256::revoked(sig, records),
            #[cfg(feature = "p384")]
            Self::P384(_) => p384::revoked(sig, records),
        }
    }
}
