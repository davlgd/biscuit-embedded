use biscuit_embedded::{Error, MAX_TOKEN, Root, verify};
const ROOT: &[u8; 32] = include_bytes!("v7/root.pub");

#[test]
fn official_chains() {
    let ids = include_str!("v7/ids.txt");
    assert_eq!(ids.lines().count(), 41);
    let mut buf = [0; MAX_TOKEN + 256];
    for (i, expected) in ids.lines().enumerate() {
        let n = i + 1;
        let bytes = std::fs::read(format!("tests/v7/{n}.bc")).unwrap();
        let result = verify(&bytes, Root::new(ROOT), &[], &mut buf);
        match n {
            2 | 4..=6 => assert_eq!(result.err(), Some(Error::Signature)),
            3 => assert_eq!(result.err(), Some(Error::Malformed)),
            36 | 37 | 40 | 41 => assert_eq!(result.err(), Some(Error::Algorithm), "case {n}"),
            _ => {
                let token = result.unwrap_or_else(|e| panic!("{n} {e:?}"));
                if !expected.is_empty() {
                    let actual: Vec<_> = token
                        .revocation_ids()
                        .map(|s| s.iter().map(|b| format!("{b:02x}")).collect::<String>())
                        .collect();
                    assert_eq!(expected, actual.join(","), "case {n}");
                }
                if n == 20 {
                    assert!(token.is_sealed())
                }
                if n == 1 {
                    assert!(!token.is_sealed());
                    let mut bytes = bytes.clone();
                    *bytes.last_mut().unwrap() ^= 1;
                    assert!(verify(&bytes, Root::new(ROOT), &[], &mut buf).is_err());
                }
                if n == 24 {
                    assert!(token.external_key(1).is_some());
                }
            }
        }
    }
}
