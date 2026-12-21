#![cfg(any(feature = "p256", feature = "p384"))]
use biscuit_embedded::*;

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// Public, sealed outputs of biscuit-auth 7.0.0. The independent issuer
// generated a root and a next key per curve, then sealed both the original
// and a child switching to an Ed25519 next key. No private keys are stored.
#[test]
fn sealed_roots_and_mixed_children() {
    let mut checked = 0;
    for line in include_str!("data/sealed.tsv").lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let k = decode(fields[1]);
        let (key, alg) = match k.len() {
            #[cfg(feature = "p256")]
            33 => (
                PublicKey::P256(k.as_slice().try_into().unwrap()),
                Algorithms::P256,
            ),
            #[cfg(feature = "p384")]
            49 => (
                PublicKey::P384(k.as_slice().try_into().unwrap()),
                Algorithms::P384,
            ),
            _ => continue,
        };
        let mut bytes = decode(fields[2]);
        let mut trust = Trust {
            key,
            id: None,
            min_signature_version: 0,
            allowed: alg,
            external: Algorithms::NONE,
        };
        let mut scratch = [0; 512];
        if fields[0] == "mixed-sealed" {
            assert_eq!(
                verify_with(&bytes, trust, &[], &mut scratch).err(),
                Some(Error::Algorithm)
            );
            trust.allowed = trust.allowed.with(Algorithms::ED25519);
        }
        let v = verify_with(&bytes, trust, &[], &mut scratch).unwrap();
        assert!(v.is_sealed());
        let ids: Vec<_> = fields[3].split(',').map(decode).collect();
        assert_eq!(ids.len(), 2 * v.block_count());
        for id in ids {
            assert_eq!(
                verify_with(&bytes, trust, &[&id], &mut scratch).err(),
                Some(Error::Revoked)
            );
        }
        *bytes.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_with(&bytes, trust, &[], &mut scratch).err(),
            Some(Error::Proof)
        );
        checked += 1;
    }
    assert_eq!(
        checked,
        2 * (usize::from(cfg!(feature = "p256")) + usize::from(cfg!(feature = "p384")))
    );
}
