use biscuit_embedded::*;
#[test]
fn blocks() {
    let mut scratch = [0; MAX_TOKEN + 256];
    for n in 1..=41 {
        if matches!(n, 2..=6 | 36 | 37 | 40 | 41) {
            continue;
        }
        let bytes = std::fs::read(format!("tests/v7/{n}.bc")).unwrap();
        let verified = verify(
            &bytes,
            Root::new(include_bytes!("v7/root.pub")),
            &[],
            &mut scratch,
        )
        .unwrap();
        let res = Workspace::new().decode(&verified);
        println!("{n} {res:?}");
        match n {
            18 => assert_eq!(res, Err(Error::Unbound)),
            39 => assert_eq!(res, Err(Error::Symbol)),
            14 | 17 | 32..=35 | 38 => assert_eq!(res, Err(Error::Unsupported)),
            _ => assert!(res.is_ok(), "{n} {res:?}"),
        }
    }
}

#[test]
fn reset_after_decode_error() {
    let mut w = Workspace::new();
    let mut scratch = [0; 512];
    let root = Root::new(include_bytes!("v7/root.pub"));
    let invalid = verify(include_bytes!("v7/39.bc"), root, &[], &mut scratch).unwrap();
    let valid = verify(include_bytes!("v7/20.bc"), root, &[], &mut scratch).unwrap();
    for _ in 0..3 {
        assert_eq!(w.decode(&invalid), Err(Error::Symbol));
        assert_eq!(w.decode(&valid).unwrap().facts, 3);
    }
}
