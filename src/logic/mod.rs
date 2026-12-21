use crate::{Error, PublicKey, Result, Verified};

mod api;
mod decode;
mod eval;
mod matches;
pub use api::*;

const APP: u16 = 1 << crate::MAX_BLOCKS;
const MAX_JOIN: usize = 32;
const MAX_VARS: usize = 12;
const MAX_STACK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Span {
    start: u16,
    end: u16,
}
impl Span {
    const EMPTY: Self = Self { start: 0, end: 0 };
    fn range(self) -> core::ops::Range<usize> {
        usize::from(self.start)..usize::from(self.end)
    }
}

struct Pool<T, const N: usize> {
    data: [T; N],
    len: u16,
}
impl<T: Copy, const N: usize> Pool<T, N> {
    const fn new(blank: T) -> Self {
        assert!(N <= u16::MAX as usize);
        Self {
            data: [blank; N],
            len: 0,
        }
    }
    fn all(&self) -> &[T] {
        &self.data[..usize::from(self.len)]
    }
    fn slice(&self, s: Span) -> &[T] {
        &self.all()[s.range()]
    }
    fn since(&self, start: u16) -> Span {
        Span {
            start,
            end: self.len,
        }
    }
    fn push(&mut self, v: T) -> Result<()> {
        *self
            .data
            .get_mut(usize::from(self.len))
            .ok_or(Error::Limit)? = v;
        self.len += 1;
        Ok(())
    }
}

/// A set is interned during decoding. Its index never leaves the workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SetId(Span);

/// Dates are Unix seconds. Variable identifiers are local to one rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Term<'a> {
    Var(u32),
    Int(i64),
    Str(&'a str),
    Date(u64),
    Bytes(&'a [u8]),
    Bool(bool),
    Null,
    #[doc(hidden)]
    Set(SetId),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Pattern<'a> {
    name: &'a str,
    terms: Span,
}
impl Pattern<'_> {
    const EMPTY: Self = Self {
        name: "",
        terms: Span::EMPTY,
    };
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Fact<'a> {
    pred: Pattern<'a>,
    origin: u16,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op<'a> {
    Value(Term<'a>),
    Unary(u32),
    Binary(u32),
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Rule<'a> {
    head: Option<Pattern<'a>>,
    body: Span,
    exprs: Span,
    origin: u16,
    trust: u16,
}
impl Rule<'_> {
    const EMPTY: Self = Self {
        head: None,
        body: Span::EMPTY,
        exprs: Span::EMPTY,
        origin: 0,
        trust: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    One,
    All,
    Reject,
}
#[derive(Clone, Copy, Debug, PartialEq)]
struct Group {
    queries: Span,
    kind: CheckKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub facts: usize,
    pub rules_and_queries: usize,
    pub checks: usize,
    pub terms: usize,
    pub operations: usize,
}

/// Storage for one request at a time. Holds borrowed names, byte arrays and strings.
/// Every load invalidates the previous logical contents, including after an error.
pub struct Workspace<'a> {
    symbols: Pool<&'a str, 96>,
    keys: Pool<PublicKey<'a>, 16>,
    facts: Pool<Fact<'a>, 80>,
    terms: Pool<Term<'a>, 256>,
    members: Pool<Term<'a>, 64>,
    sets: Pool<Span, 24>,
    body: Pool<Pattern<'a>, 128>,
    exprs: Pool<Span, 96>,
    ops: Pool<Op<'a>, 256>,
    rules: Pool<Rule<'a>, 80>,
    checks: Pool<Group, 64>,
}
impl Default for Workspace<'_> {
    fn default() -> Self {
        Self::new()
    }
}
impl<'a> Workspace<'a> {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            symbols: Pool::new(""),
            keys: Pool::new(PublicKey::Ed25519(&[0; 32])),
            facts: Pool::new(Fact {
                pred: Pattern::EMPTY,
                origin: 0,
            }),
            terms: Pool::new(Term::Null),
            members: Pool::new(Term::Null),
            sets: Pool::new(Span::EMPTY),
            body: Pool::new(Pattern::EMPTY),
            exprs: Pool::new(Span::EMPTY),
            ops: Pool::new(Op::Value(Term::Null)),
            rules: Pool::new(Rule::EMPTY),
            checks: Pool::new(Group {
                queries: Span::EMPTY,
                kind: CheckKind::One,
            }),
        }
    }

    fn reset(&mut self) {
        self.symbols.len = 0;
        self.keys.len = 0;
        self.facts.len = 0;
        self.terms.len = 0;
        self.members.len = 0;
        self.sets.len = 0;
        self.body.len = 0;
        self.exprs.len = 0;
        self.ops.len = 0;
        self.rules.len = 0;
        self.checks.len = 0;
    }
    /// Occupied slots at the end of the last operation, possibly partial
    /// on failure. Counts do not grant access or predict future usage.
    pub fn stats(&self) -> Stats {
        Stats {
            facts: self.facts.all().len(),
            rules_and_queries: self.rules.all().len(),
            checks: self.checks.all().len(),
            terms: self.terms.all().len(),
            operations: self.ops.all().len(),
        }
    }

    /// Validate every signed block and resolve references at its point of use.
    /// This does not evaluate checks or grant access.
    pub fn decode<S: Copy>(&mut self, token: &Verified<'a, S>) -> Result<Stats> {
        self.reset();
        for index in 0..token.block_count() {
            self.block(token, index)?;
        }
        Ok(self.stats())
    }

    fn validate_rule(&self, r: Rule<'a>) -> Result<()> {
        if r.body.range().len() > MAX_JOIN {
            return Err(Error::Limit);
        }
        let mut ids = [0; MAX_VARS];
        let mut count = 0;
        for p in self.body.slice(r.body) {
            for t in self.terms.slice(p.terms) {
                if let Term::Var(v) = t
                    && !ids[..count].contains(v)
                {
                    *ids.get_mut(count).ok_or(Error::Limit)? = *v;
                    count += 1;
                }
            }
        }
        let bound = |t: &Term| match t {
            Term::Var(v) if !ids[..count].contains(v) => Err(Error::Unbound),
            _ => Ok(()),
        };
        if let Some(head) = r.head {
            for t in self.terms.slice(head.terms) {
                bound(t)?;
            }
        }
        for expr in self.exprs.slice(r.exprs) {
            let mut depth = 0;
            for op in self.ops.slice(*expr) {
                match op {
                    Op::Value(t) => {
                        bound(t)?;
                        depth += 1;
                        if depth > MAX_STACK {
                            return Err(Error::Limit);
                        }
                    }
                    Op::Unary(_) if depth >= 1 => (),
                    Op::Binary(_) if depth >= 2 => depth -= 1,
                    _ => return Err(Error::Expression),
                }
            }
            if depth != 1 {
                return Err(Error::Expression);
            }
        }
        Ok(())
    }
}
