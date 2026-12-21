use super::decode::Signers;
use super::*;

/// Names and scalar data are borrowed for the workspace lifetime. The list
/// holding the arguments needs to live only until the request returns.
#[derive(Clone, Copy)]
pub struct Predicate<'q, 'a> {
    pub name: &'a str,
    pub terms: &'q [Term<'a>],
}
impl<'q, 'a> Predicate<'q, 'a> {
    pub const fn new(name: &'a str, terms: &'q [Term<'a>]) -> Self {
        Self { name, terms }
    }
}

#[derive(Clone, Copy)]
pub enum Scope<'q> {
    Authority,
    SignedBy(&'q [u8; 32]),
    #[cfg(any(feature = "p256", feature = "p384"))]
    SignedByKey(PublicKey<'q>),
}

#[derive(Clone, Copy)]
pub enum Comparison {
    Less,
    Greater,
    AtMost,
    AtLeast,
    Equal,
    NotEqual,
    Contains,
    Prefix,
    Suffix,
}
#[derive(Clone, Copy)]
pub struct Filter<'a>(pub Term<'a>, pub Comparison, pub Term<'a>);

/// A conjunction of predicates and optional filters. An explicit scope
/// replaces the default trust in the authority. Local facts remain trusted.
#[derive(Clone, Copy)]
pub struct Query<'q, 'a> {
    body: &'q [Predicate<'q, 'a>],
    scopes: &'q [Scope<'q>],
    filters: &'q [Filter<'a>],
    constant: Option<bool>,
}
impl<'q, 'a> Query<'q, 'a> {
    /// Empty queries are rejected. Use always() for an explicit catch-all.
    pub const fn new(body: &'q [Predicate<'q, 'a>]) -> Self {
        Self {
            body,
            scopes: &[],
            filters: &[],
            constant: None,
        }
    }
    pub const fn always() -> Self {
        Self {
            constant: Some(true),
            ..Self::new(&[])
        }
    }
    pub const fn never() -> Self {
        Self {
            constant: Some(false),
            ..Self::new(&[])
        }
    }
    /// Set all trust scopes, replacing any previous list. An empty list restores default trust.
    pub const fn trusting(mut self, scopes: &'q [Scope<'q>]) -> Self {
        self.scopes = scopes;
        self
    }
    /// Set the complete conjunction of filters, replacing any previous list.
    pub const fn filter(mut self, filters: &'q [Filter<'a>]) -> Self {
        self.filters = filters;
        self
    }
}

#[derive(Clone, Copy)]
pub struct Derivation<'q, 'a> {
    pub head: Predicate<'q, 'a>,
    pub when: Query<'q, 'a>,
}

#[derive(Clone, Copy)]
pub struct Check<'q, 'a> {
    pub kind: CheckKind,
    pub any: &'q [Query<'q, 'a>],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}
#[derive(Clone, Copy)]
pub struct Policy<'q, 'a> {
    pub effect: Effect,
    pub any: &'q [Query<'q, 'a>],
}
impl<'q, 'a> Policy<'q, 'a> {
    pub const fn allow(any: &'q [Query<'q, 'a>]) -> Self {
        Self {
            effect: Effect::Allow,
            any,
        }
    }
    pub const fn deny(any: &'q [Query<'q, 'a>]) -> Self {
        Self {
            effect: Effect::Deny,
            any,
        }
    }
}

pub struct Request<'q, 'a> {
    pub facts: &'q [Predicate<'q, 'a>],
    pub rules: &'q [Derivation<'q, 'a>],
    pub checks: &'q [Check<'q, 'a>],
    pub policies: &'q [Policy<'q, 'a>],
    /// Logical evaluation units, independent of CPU time.
    pub max_steps: u32,
}
impl<'q, 'a> Request<'q, 'a> {
    pub const fn new(facts: &'q [Predicate<'q, 'a>], policies: &'q [Policy<'q, 'a>]) -> Self {
        Self {
            facts,
            rules: &[],
            checks: &[],
            policies,
            max_steps: 20_000,
        }
    }
}

/// Only Ok(Decision::Allow { .. }) grants access. Indexes are zero-based.
/// Token checks precede local checks in the flattened check index.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow { policy: usize },
    Deny { policy: usize },
    FailedCheck { check: usize },
    NoMatch,
}

impl Decision {
    /// The matching allow policy, if any. An error is never a grant.
    pub fn allowed_policy(result: Result<Self>) -> Option<usize> {
        if let Ok(Self::Allow { policy }) = result {
            Some(policy)
        } else {
            None
        }
    }
}

fn bounded(t: Term<'_>) -> Result<()> {
    match t {
        Term::Str(s) if s.len() > crate::MAX_TOKEN => Err(Error::Limit),
        Term::Bytes(b) if b.len() > crate::MAX_TOKEN => Err(Error::Limit),
        Term::Set(_) => Err(Error::Unsupported),
        _ => Ok(()),
    }
}
impl<'a> Workspace<'a> {
    fn pattern(&mut self, p: Predicate<'_, 'a>, ground: bool) -> Result<Pattern<'a>> {
        let start = self.terms.len;
        bounded(Term::Str(p.name))?;
        for &t in p.terms {
            bounded(t)?;
            if ground && matches!(t, Term::Var(_)) {
                return Err(Error::Unbound);
            }
            self.terms.push(t)?;
        }
        Ok(Pattern {
            name: p.name,
            terms: self.terms.since(start),
        })
    }

    fn local_rule<S: Copy>(
        &mut self,
        token: &Verified<'a, S>,
        head: Option<Pattern<'a>>,
        q: Query<'_, 'a>,
    ) -> Result<()> {
        if q.body.is_empty() && q.constant.is_none() && q.filters.is_empty() {
            return Err(Error::Malformed);
        }
        if q.scopes.len() > 16 {
            return Err(Error::Limit);
        }
        let mut trust = if q.scopes.is_empty() { APP | 1 } else { APP };
        for s in q.scopes {
            trust |= match s {
                Scope::Authority => 1,
                Scope::SignedBy(k) => token.signed_by(PublicKey::Ed25519(k)),
                #[cfg(any(feature = "p256", feature = "p384"))]
                Scope::SignedByKey(k) => token.signed_by(*k),
            };
        }
        let start = self.body.len;
        for &p in q.body {
            let pred = self.pattern(p, false)?;
            self.body.push(pred)?;
        }
        let exprs = self.exprs.len;
        if let Some(b) = q.constant {
            let mark = self.ops.len;
            self.ops.push(Op::Value(Term::Bool(b)))?;
            self.exprs.push(self.ops.since(mark))?;
        }
        for &Filter(a, op, b) in q.filters {
            bounded(a)?;
            bounded(b)?;
            let mark = self.ops.len;
            self.ops.push(Op::Value(a))?;
            self.ops.push(Op::Value(b))?;
            self.ops.push(Op::Binary(match op {
                Comparison::Less => 0,
                Comparison::Greater => 1,
                Comparison::AtMost => 2,
                Comparison::AtLeast => 3,
                Comparison::Equal => 21,
                Comparison::NotEqual => 22,
                Comparison::Contains => 5,
                Comparison::Prefix => 6,
                Comparison::Suffix => 7,
            }))?;
            self.exprs.push(self.ops.since(mark))?;
        }
        let r = Rule {
            head,
            body: self.body.since(start),
            exprs: self.exprs.since(exprs),
            origin: APP,
            trust,
        };
        self.validate_rule(r)?;
        self.rules.push(r)
    }
    fn group<S: Copy>(
        &mut self,
        token: &Verified<'a, S>,
        any: &[Query<'_, 'a>],
        kind: CheckKind,
    ) -> Result<Group> {
        if any.is_empty() {
            return Err(Error::Malformed);
        }
        let start = self.rules.len;
        for &q in any {
            self.local_rule(token, None, q)?;
        }
        Ok(Group {
            queries: self.rules.since(start),
            kind,
        })
    }

    /// Recheck the root, signatures and revocation list for this request.
    /// Only an explicit Allow is a grant. For preverified input see authorize().
    pub fn decide(
        &mut self,
        raw: &'a [u8],
        root: crate::Root<'_>,
        revoked: &[[u8; 64]],
        scratch: &mut [u8],
        request: &Request<'_, 'a>,
    ) -> Result<Decision> {
        self.reset();
        let token = crate::verify(raw, root, revoked, scratch)?;
        self.authorize(&token, request)
    }

    /// Recheck a mixed chain and its revocation list before each decision.
    pub fn decide_with(
        &mut self,
        raw: &'a [u8],
        trust: crate::Trust<'_>,
        revoked: &[&[u8]],
        scratch: &mut [u8],
        request: &Request<'_, 'a>,
    ) -> Result<Decision> {
        self.reset();
        let token = crate::verify_with(raw, trust, revoked, scratch)?;
        self.authorize(&token, request)
    }

    /// Decode from scratch, import trusted application data, derive facts,
    /// enforce all checks and select the first matching policy.
    pub fn authorize<S: Copy>(
        &mut self,
        token: &Verified<'a, S>,
        request: &Request<'_, 'a>,
    ) -> Result<Decision> {
        self.decode(token)?;
        if request.policies.is_empty() {
            return Err(Error::NoPolicy);
        }
        if request.max_steps > 1_000_000 {
            return Err(Error::Limit);
        }
        for &p in request.facts {
            let pred = self.pattern(p, true)?;
            self.facts.push(Fact { pred, origin: APP })?;
        }
        for r in request.rules {
            let head = self.pattern(r.head, false)?;
            self.local_rule(token, Some(head), r.when)?;
        }
        for check in request.checks {
            let group = self.group(token, check.any, check.kind)?;
            self.checks.push(group)?;
        }
        let mut policies = Pool::<_, 16>::new((
            Effect::Deny,
            Group {
                queries: Span::EMPTY,
                kind: CheckKind::One,
            },
        ));
        for p in request.policies {
            policies.push((p.effect, self.group(token, p.any, CheckKind::One)?))?;
        }
        self.evaluate(policies.all(), request.max_steps)
    }
}
