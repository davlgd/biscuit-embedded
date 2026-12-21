use biscuit_embedded::{Error, MAX_TOKEN, Root, verify};
const ROOT: &[u8; 32] = include_bytes!("data/root.pub");
const SIX: &[u8] = include_bytes!("data/6.bc");

#[test]
fn station_chain() {
    let mut scratch = [0; 512];
    for (n, t) in [
        (1, &include_bytes!("data/1.bc")[..]),
        (3, include_bytes!("data/3.bc")),
        (6, SIX),
    ] {
        let token = verify(t, Root::new(ROOT), &[], &mut scratch).unwrap();
        assert!(token.is_sealed());
        assert_eq!(token.block_count(), n);
        for id in token.revocation_ids() {
            assert_eq!(
                verify(t, Root::new(ROOT), &[*id], &mut scratch).err(),
                Some(Error::Revoked)
            );
        }
    }
}
#[test]
fn scratch_proof_and_limits() {
    let root = Root::new(ROOT);
    let mut buf = [0; 135];
    assert!(verify(SIX, root, &[], &mut buf).is_ok());
    assert_eq!(
        verify(SIX, root, &[], &mut buf[..134]).err(),
        Some(Error::Scratch)
    );
    assert_eq!(
        verify(
            SIX,
            Root {
                id: Some(1),
                ..root
            },
            &[],
            &mut buf
        )
        .err(),
        Some(Error::RootId)
    );
    assert_eq!(
        verify(
            SIX,
            Root {
                min_signature_version: 1,
                ..root
            },
            &[],
            &mut buf
        )
        .err(),
        Some(Error::Version)
    );
    assert_eq!(
        verify(&[0; MAX_TOKEN + 1], root, &[], &mut buf).err(),
        Some(Error::Limit)
    );
    assert_eq!(
        verify(&[0; MAX_TOKEN], root, &[], &mut buf).err(),
        Some(Error::Malformed)
    );
    assert_eq!(
        verify(SIX, root, &[[0; 64]; 257], &mut buf).err(),
        Some(Error::Limit)
    );
    let mut changed = SIX.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(&changed, root, &[], &mut buf).err(),
        Some(Error::Proof)
    );
    for n in 0..SIX.len() {
        assert!(verify(&SIX[..n], root, &[], &mut buf).is_err());
    }
}
#[test]
fn eight_blocks_and_key_id() {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[1; 32]);
    let public = key.verifying_key().to_bytes();
    let mut message = vec![24, 3, 0, 0, 0, 0];
    message.extend(public);
    let mut block = vec![10, 2, 24, 3, 18, 36, 8, 0, 18, 32];
    block.extend(public);
    block.extend([26, 64]);
    block.extend(key.sign(&message).to_bytes());
    let mut raw = vec![8, 7, 18, block.len() as u8];
    raw.extend(&block);
    raw.extend([34, 34, 10, 32]);
    raw.extend([1; 32]);
    let root = Root {
        id: Some(7),
        ..Root::new(&public)
    };
    for _ in 1..8 {
        raw.extend([26, block.len() as u8]);
        raw.extend(&block);
    }
    let mut buf = [0; 256];
    assert_eq!(verify(&raw, root, &[], &mut buf).unwrap().block_count(), 8);
    raw.extend([26, block.len() as u8]);
    raw.extend(block);
    assert_eq!(verify(&raw, root, &[], &mut buf).err(), Some(Error::Limit));
}
