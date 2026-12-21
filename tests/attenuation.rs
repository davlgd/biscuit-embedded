#![cfg(feature = "attenuation")]
use biscuit_embedded::*;
const P: &[u8] = include_bytes!("v7/1.bc");
const ROOT: Root = Root::new(include_bytes!("v7/root.pub"));
#[test]
fn sealed_and_bounded() {
    let mut data = [0; MAX_TOKEN];
    let mut tmp = [0; MAX_TOKEN + 256];
    let seed = [7; 32];
    let n = P.len() + 160;
    let child = seal_for_read(P, ROOT, &[], &seed, &mut tmp, &mut data[..n]).unwrap();
    assert_eq!(child.len(), n);
    let parsed = verify(child, ROOT, &[], &mut tmp).unwrap();
    assert!(parsed.is_sealed());
    let old = verify(P, ROOT, &[], &mut tmp).unwrap();
    assert_eq!(parsed.block_count(), old.block_count() + 1);
    assert!(
        parsed
            .revocation_ids()
            .take(old.block_count())
            .eq(old.revocation_ids())
    );
    Workspace::new().decode(&parsed).unwrap();
    let mut other = [0; MAX_TOKEN];
    assert_eq!(
        seal_for_read(child, ROOT, &[], &seed, &mut tmp, &mut other),
        Err(Error::Unsupported)
    );
    for id in parsed.revocation_ids() {
        assert_eq!(
            seal_for_read(P, ROOT, &[*id], &seed, &mut tmp, &mut other),
            Err(Error::Revoked)
        );
    }
    assert_eq!(
        seal_for_read(P, ROOT, &[], &seed, &mut tmp, &mut other[..n - 1]),
        Err(Error::Scratch)
    );
    assert_eq!(
        seal_for_read(P, ROOT, &[], &seed, &mut [], &mut other),
        Err(Error::Scratch)
    );
    assert_eq!(
        seal_for_read(
            P,
            ROOT,
            &[],
            P[P.len() - 32..].try_into().unwrap(),
            &mut tmp,
            &mut other
        ),
        Err(Error::Key)
    );
    assert_eq!(
        seal_for_read(P, Root::new(&[1; 32]), &[], &seed, &mut tmp, &mut other).ok(),
        None
    );
}
