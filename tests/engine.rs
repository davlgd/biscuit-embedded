use biscuit_embedded::{Predicate as P, Query as Q, Term::*, *};

fn one() -> Verified<'static> {
    verify(
        include_bytes!("data/1.bc"),
        Root::new(include_bytes!("data/root.pub")),
        &[],
        &mut [0; 256],
    )
    .unwrap()
}
const ALLOW: &[Policy] = &[Policy::allow(&[Q::always()])];

#[test]
fn no_implicit_grants() {
    let mut w = Workspace::new();
    let v = one();
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &[])),
        Err(Error::NoPolicy)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &[Policy::allow(&[])])),
        Err(Error::Malformed)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &[Policy::allow(&[Q::new(&[])])])),
        Err(Error::Malformed)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&[P::new("x", &[Var(1)])], ALLOW)),
        Err(Error::Unbound)
    );
    let always = [Q::always()];
    let never = [Q::never()];
    let policies = [Policy::allow(&never), Policy::deny(&always), ALLOW[0]];
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &policies)),
        Ok(Decision::Deny { policy: 1 })
    );
}

#[test]
fn third_party_provenance_survives_two_rounds() {
    let v = verify(
        include_bytes!("v7/24.bc"),
        Root::new(include_bytes!("v7/root.pub")),
        &[],
        &mut [0; 512],
    )
    .unwrap();
    let trusted = [Scope::SignedBy(v.external_key(1).unwrap())];
    let group = [P::new("group", &[Str("admin")])];
    let middle = [P::new("member", &[Str("Alice")])];
    let final_pred = [P::new("local", &[Str("ok")])];
    // Deliberately put the consumer before its producer.
    let rules = [
        Derivation {
            head: final_pred[0],
            when: Q::new(&middle).trusting(&trusted),
        },
        Derivation {
            head: middle[0],
            when: Q::new(&group).trusting(&trusted),
        },
    ];
    let mut w = Workspace::new();
    let default = [Q::new(&final_pred)];
    let policies = [Policy::allow(&default)];
    let request = Request {
        rules: &rules,
        ..Request::new(&[], &policies)
    };
    assert_eq!(w.authorize(&v, &request), Ok(Decision::NoMatch));
    let policy = [Q::new(&final_pred).trusting(&trusted)];
    assert_eq!(
        w.authorize(
            &v,
            &Request {
                policies: &[Policy::allow(&policy)],
                ..request
            }
        ),
        Ok(Decision::Allow { policy: 0 })
    );
    // Equal facts can also be supported by a trusted local rule.
    let both = [
        rules[0],
        rules[1],
        Derivation {
            head: final_pred[0],
            when: Q::always(),
        },
    ];
    assert_eq!(
        w.authorize(
            &v,
            &Request {
                rules: &both,
                ..request
            }
        ),
        Ok(Decision::Allow { policy: 0 })
    );
    assert_eq!(w.authorize(&v, &request), Ok(Decision::NoMatch));
}

#[test]
fn repeated_variables_and_rollback() {
    let mut w = Workspace::new();
    let v = one();
    let facts = [
        P::new("pair", &[Int(1), Int(2)]),
        P::new("pair", &[Int(3), Int(3)]),
        P::new("known", &[Int(3)]),
    ];
    let body = [
        P::new("pair", &[Var(8), Var(8)]),
        P::new("known", &[Var(8)]),
    ];
    let q = [Q::new(&body)];
    let policy = [Policy::allow(&q)];
    assert_eq!(
        w.authorize(
            &v,
            &Request::new(&facts[..1], &[Policy::allow(&[Q::new(&body[..1])])])
        ),
        Ok(Decision::NoMatch)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&facts, &policy)),
        Ok(Decision::Allow { policy: 0 })
    );
}
#[test]
fn capacity_and_work_fail_closed() {
    let mut w = Workspace::new();
    let v = one();
    let facts = [P::new("p", &[Int(1)]); 79];
    assert_eq!(
        w.authorize(&v, &Request::new(&facts, ALLOW)),
        Err(Error::Limit)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&facts[..78], ALLOW)),
        Ok(Decision::Allow { policy: 0 })
    );
    let body = [P::new("p", &[Var(1)]), P::new("absent", &[Var(1)])];
    let q = [Q::new(&body)];
    let policies = [Policy::deny(&q), ALLOW[0]];
    let mut r = Request::new(&facts[..8], &policies);
    r.max_steps = 40;
    assert_eq!(w.authorize(&v, &r), Err(Error::Work));
    r.max_steps = 1000;
    assert_eq!(w.authorize(&v, &r), Ok(Decision::Allow { policy: 1 }));
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &[ALLOW[0]; 17])),
        Err(Error::Limit)
    );
    assert_eq!(
        w.authorize(&v, &Request::new(&[], ALLOW)),
        Ok(Decision::Allow { policy: 0 })
    );
}

#[test]
fn resource_join_and_date_filter() {
    let facts = [
        P::new("resource", &[Str("sensor")]),
        P::new("operation", &[Str("read")]),
        P::new("time", &[Date(10)]),
    ];
    let body = [
        P::new("resource", &[Var(1)]),
        P::new("operation", &[Var(2)]),
        P::new("right", &[Var(1), Var(2)]),
        P::new("time", &[Var(3)]),
    ];
    let mut w = Workspace::new();
    for (deadline, expected) in [(10, Decision::NoMatch), (11, Decision::Allow { policy: 0 })] {
        let filters = [Filter(Var(3), Comparison::Less, Date(deadline))];
        let q = [Q::new(&body).filter(&filters)];
        assert_eq!(
            w.authorize(&one(), &Request::new(&facts, &[Policy::allow(&q)])),
            Ok(expected)
        );
    }
}

#[test]
fn one_call_rechecks_revocations() {
    let mut w = Workspace::new();
    let mut scratch = [0; 512];
    let request = Request::new(&[], ALLOW);
    let id = *one().revocation_ids().next().unwrap();
    let raw = include_bytes!("data/1.bc");
    let root = Root::new(include_bytes!("data/root.pub"));
    assert_eq!(
        w.decide(raw, root, &[], &mut scratch, &request),
        Ok(Decision::Allow { policy: 0 })
    );
    assert_eq!(
        w.decide(raw, root, &[id], &mut scratch, &request),
        Err(Error::Revoked)
    );
    assert_eq!(
        w.decide(raw, root, &[], &mut [], &request),
        Err(Error::Scratch)
    );
    assert_eq!(
        w.decide(raw, root, &[], &mut scratch, &request),
        Ok(Decision::Allow { policy: 0 })
    );
}

#[test]
fn joins_and_variables_are_bounded_before_execution() {
    let mut w = Workspace::new();
    let v = one();
    let body = [P::new("x", &[]); 33];
    for (parts, expected) in [
        (&body[..32], Ok(Decision::NoMatch)),
        (&body[..], Err(Error::Limit)),
    ] {
        let q = [Q::new(parts)];
        assert_eq!(
            w.authorize(&v, &Request::new(&[], &[Policy::allow(&q)])),
            expected
        );
    }
    let variables: [Term; 13] = core::array::from_fn(|i| Var(i as u32));
    let query = [P::new("x", &variables)];
    assert_eq!(
        w.authorize(&v, &Request::new(&[], &[Policy::allow(&[Q::new(&query)])])),
        Err(Error::Limit)
    );
    assert_eq!(
        w.authorize(
            &v,
            &Request {
                max_steps: 0,
                ..Request::new(&[], ALLOW)
            }
        ),
        Err(Error::Work)
    );
}
#[test]
fn recursion_stops_at_a_fixed_point() {
    let mut w = Workspace::new();
    let v = one();
    let facts = [
        P::new("path", &[Int(1), Int(2)]),
        P::new("edge", &[Int(2), Int(3)]),
        P::new("edge", &[Int(3), Int(2)]),
        P::new("edge", &[Int(3), Int(4)]),
    ];
    let body = [
        P::new("path", &[Var(1), Var(2)]),
        P::new("edge", &[Var(2), Var(3)]),
    ];
    let rules = [Derivation {
        head: P::new("path", &[Var(1), Var(3)]),
        when: Q::new(&body),
    }];
    let query = [P::new("path", &[Int(1), Int(4)])];
    let q = [Q::new(&query)];
    let policies = [Policy::allow(&q)];
    let r = Request {
        rules: &rules,
        ..Request::new(&facts, &policies)
    };
    assert_eq!(w.authorize(&v, &r), Ok(Decision::Allow { policy: 0 }));
    assert_eq!(
        w.authorize(&v, &Request::new(&facts, &policies)),
        Ok(Decision::NoMatch)
    );
}

#[test]
fn diagnostic_counts_reset_on_a_new_request() {
    let mut w = Workspace::new();
    let v = one();
    w.decode(&v).unwrap();
    assert!(w.stats().facts > 0);
    let r = w.decide(
        &[],
        Root::new(include_bytes!("data/root.pub")),
        &[],
        &mut [0; 256],
        &Request::new(&[], ALLOW),
    );
    assert!(r.is_err());
    assert_eq!(Decision::allowed_policy(r), None);
    assert_eq!(w.stats().facts, 0);
    assert_eq!(w.stats().terms, 0);
}
