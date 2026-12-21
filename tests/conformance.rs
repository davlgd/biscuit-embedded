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

const ECDSA_REQUEST: Request<'static, 'static> = include!("v7/ecdsa_request.rs");

fn profile() -> Trust<'static> {
    let mut trust = Trust::from(Root::new(include_bytes!("v7/root.pub")));
    #[cfg(feature = "p256")]
    {
        trust.allowed = trust.allowed.with(Algorithms::P256);
    }
    #[cfg(feature = "p384")]
    {
        trust.allowed = trust.allowed.with(Algorithms::P384);
    }
    trust.external = trust.allowed;
    trust
}
fn compiled(n: u8) -> bool {
    (cfg!(feature = "p256") || !matches!(n, 36 | 37))
        && (cfg!(feature = "p384") || !matches!(n, 40 | 41))
}
#[test]
fn explicit_policy_outcomes() {
    let mut scratch = [0; MAX_TOKEN + 256];
    let mut matched = 0;
    for (n, expected, request) in CASES {
        let bytes = std::fs::read(format!("tests/v7/{n}.bc")).unwrap();
        let request = if matches!(expected, Expected::Algorithm) {
            &ECDSA_REQUEST
        } else {
            request
        };
        let decision = Workspace::new().decide_with(&bytes, profile(), &[], &mut scratch, request);
        if !compiled(*n) {
            assert_eq!(decision, Err(Error::Algorithm));
            continue;
        }
        match expected {
            Expected::Algorithm => {
                assert_eq!(decision, Ok(Decision::Allow { policy: 0 }), "sample {n}")
            }
            _ => {
                let original = Workspace::new().decide(
                    &bytes,
                    Root::new(include_bytes!("v7/root.pub")),
                    &[],
                    &mut scratch,
                    request,
                );
                assert_eq!(decision, original, "sample {n}");
                if matches!(expected, Expected::Unsupported) {
                    continue;
                }
            }
        }
        matched += 1;
    }
    assert_eq!(
        matched,
        42 + 2 * usize::from(cfg!(feature = "p256")) + 2 * usize::from(cfg!(feature = "p384"))
    );
}

#[cfg(any(feature = "p256", feature = "p384"))]
#[test]
fn proofs_revocations_and_third_party_scopes() {
    let mut scratch = [0; MAX_TOKEN + 256];
    for (n, _, _) in CASES
        .iter()
        .filter(|(n, _, _)| matches!(n, 36 | 37 | 40 | 41) && compiled(*n))
    {
        let mut bytes = std::fs::read(format!("tests/v7/{n}.bc")).unwrap();
        let trust = profile();
        let token = verify_with(&bytes, trust, &[], &mut scratch).unwrap();
        let ids: Vec<Vec<u8>> = include_str!("v7/ids.txt")
            .lines()
            .nth(usize::from(*n) - 1)
            .unwrap()
            .split(',')
            .map(|hex| {
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect()
            })
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(
            token
                .revocation_ids()
                .eq(ids[..2].iter().map(Vec::as_slice))
        );
        for id in &ids {
            assert_eq!(
                verify_with(&bytes, trust, &[id], &mut scratch).err(),
                Some(Error::Revoked)
            );
        }
        assert_eq!(
            verify_with(&bytes, trust, &[&[0; 105]], &mut scratch).err(),
            Some(Error::Limit)
        );
        assert_eq!(
            verify_with(&bytes, trust, &[], &mut []).err(),
            Some(Error::Scratch)
        );
        assert!(!token.is_sealed());
        if matches!(*n, 37 | 41) {
            let mut denied = trust;
            denied.external = Algorithms::ED25519;
            assert_eq!(
                verify_with(&bytes, denied, &[], &mut scratch).err(),
                Some(Error::Algorithm)
            );
            let signer = token.signer(1).unwrap();
            let body = [P::new("from_third", &[Bool(true)])];
            for (scope, allow) in [
                (Scope::SignedByKey(signer), true),
                (Scope::Authority, false),
                (Scope::SignedBy(&[0; 32]), false),
            ] {
                let scopes = [scope];
                let queries = [Q::new(&body).trusting(&scopes)];
                let policies = [Policy::allow(&queries)];
                let policy = Request::new(ECDSA_REQUEST.facts, &policies);
                let result = Workspace::new().authorize(&token, &policy);
                assert_eq!(Decision::allowed_policy(result).is_some(), allow);
            }
        }
        *bytes.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_with(&bytes, trust, &[], &mut scratch).err(),
            Some(Error::Proof)
        );
    }
}
