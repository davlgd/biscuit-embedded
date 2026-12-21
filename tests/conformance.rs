use biscuit_embedded::{Predicate as P, Query as Q, Term::*, *};
#[derive(Debug)]
enum Expected {
    Allow(usize),
    FailedCheck,
    Expression,
    Unbound,
    Symbol,
    Signature,
    Malformed,
    Unsupported,
    Algorithm,
}
const CASES: &[(u8, Expected, Request<'static, 'static>)] = include!("v7/cases.rs");

#[test]
fn official_outcomes() {
    let mut scratch = [0; MAX_TOKEN + 256];
    let (mut matched, mut unsupported, mut ecdsa) = (0, 0, 0);
    for (index, (n, expected, request)) in CASES.iter().enumerate() {
        let bytes = std::fs::read(format!("tests/v7/{n}.bc")).unwrap();
        let res = verify(
            &bytes,
            Root::new(include_bytes!("v7/root.pub")),
            &[],
            &mut scratch,
        )
        .and_then(|v| Workspace::new().authorize(&v, request));
        println!("{index} test{n:03} {expected:?} {res:?}");
        assert_eq!(
            Decision::allowed_policy(res),
            match expected {
                Expected::Allow(p) => Some(*p),
                _ => None,
            }
        );
        match expected {
            Expected::Allow(p) => assert_eq!(res, Ok(Decision::Allow { policy: *p })),
            Expected::FailedCheck => assert!(matches!(res, Ok(Decision::FailedCheck { .. }))),
            Expected::Signature => assert_eq!(res, Err(Error::Signature)),
            Expected::Malformed => assert_eq!(res, Err(Error::Malformed)),
            Expected::Unbound => assert_eq!(res, Err(Error::Unbound)),
            Expected::Symbol => assert_eq!(res, Err(Error::Symbol)),
            Expected::Expression => assert_eq!(res, Err(Error::Expression)),
            Expected::Unsupported => {
                assert_eq!(res, Err(Error::Unsupported));
                unsupported += 1;
                continue;
            }
            Expected::Algorithm => {
                assert_eq!(res, Err(Error::Algorithm));
                ecdsa += 1;
                continue;
            }
        }
        matched += 1;
    }
    assert_eq!((matched, unsupported, ecdsa), (42, 8, 4));
}
