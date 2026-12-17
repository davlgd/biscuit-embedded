use biscuit_embedded::{
    Decision, Policy, Predicate as P, Query, Request, Result, Term::Str, Verified, Workspace,
};
pub fn decide<'a>(w: &mut Workspace<'a>, token: &Verified<'a>, op: &'a str) -> Result<Decision> {
    let operation = [Str(op)];
    let right = [Str("sensor"), Str(op)];
    let facts = [
        P::new("operation", &operation),
        P::new("resource", &[Str("sensor")]),
        P::new("station", &[Str("A")]),
        P::new("window", &[Str("open")]),
        P::new("sample", &[Str("saved")]),
    ];
    let body = [P::new("right", &right)];
    let queries = [Query::new(&body)];
    w.authorize(token, &Request::new(&facts, &[Policy::allow(&queries)]))
}
