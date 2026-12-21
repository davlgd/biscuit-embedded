use super::*;
use crate::{
    chain::public_key,
    wire::{Fields, once},
};

const DEFAULTS: [&str; 28] = [
    "read",
    "write",
    "resource",
    "operation",
    "right",
    "time",
    "role",
    "owner",
    "tenant",
    "namespace",
    "user",
    "team",
    "service",
    "admin",
    "email",
    "group",
    "member",
    "ip_address",
    "client",
    "client_ip",
    "domain",
    "path",
    "version",
    "cluster",
    "node",
    "hostname",
    "nonce",
    "query",
];

#[derive(Clone, Copy)]
struct Context<'t, 'a> {
    token: &'t dyn Signers<'a>,
    symbols: u16,
    keys: u16,
    version: u32,
    origin: u16,
    trust: u16,
}
impl Context<'_, '_> {
    fn require(self, version: u32) -> Result<()> {
        if self.version < version {
            Err(Error::Version)
        } else {
            Ok(())
        }
    }
}
fn text(b: &[u8]) -> Result<&str> {
    core::str::from_utf8(b).map_err(|_| Error::Malformed)
}

pub(super) trait Signers<'a> {
    fn signed_by(&self, key: PublicKey<'_>) -> u16;
}
impl<'a, S: Copy> Signers<'a> for Verified<'a, S> {
    fn signed_by(&self, key: PublicKey<'_>) -> u16 {
        let mut mask = 0;
        for i in 1..self.block_count() {
            if self.signer(i) == Some(key) {
                mask |= 1 << i;
            }
        }
        mask
    }
}

impl<'a> Workspace<'a> {
    fn symbol(&self, c: Context<'_, 'a>, index: u64) -> Result<&'a str> {
        let id = usize::try_from(index).map_err(|_| Error::Symbol)?;
        let value = if id < 1024 {
            DEFAULTS.get(id)
        } else {
            self.symbols
                .slice(self.symbols.since(c.symbols))
                .get(id - 1024)
        };
        value.copied().ok_or(Error::Symbol)
    }

    fn scope(&self, c: Context<'_, 'a>, raw: &[u8]) -> Result<u16> {
        c.require(4)?;
        let (tag, v) = Fields(raw).single()?;
        match tag {
            1 => match v.u32()? {
                0 => Ok(1),
                1 => Ok(c.origin | (c.origin - 1)),
                _ => Err(Error::Unsupported),
            },
            2 => {
                let id = usize::try_from(v.number()?).map_err(|_| Error::Symbol)?;
                let k = self
                    .keys
                    .slice(self.keys.since(c.keys))
                    .get(id)
                    .ok_or(Error::Symbol)?;
                Ok(c.token.signed_by(*k))
            }
            _ => Err(Error::Unsupported),
        }
    }

    pub(super) fn block<S: Copy>(&mut self, token: &Verified<'a, S>, index: usize) -> Result<()> {
        let raw = token.payload(index).ok_or(Error::Malformed)?;
        let isolated = token.signer(index).is_some();
        let symbols = if isolated { self.symbols.len } else { 0 };
        let keys = if isolated { self.keys.len } else { 0 };
        let mut fields = Fields(raw);
        let (mut version, mut context) = (None, None);
        // A block may refer to all of its own declarations, in any wire order.
        while let Some((id, v)) = fields.next()? {
            match id {
                1 => {
                    let s = text(v.bytes()?)?;
                    if DEFAULTS.contains(&s)
                        || self.symbols.slice(self.symbols.since(symbols)).contains(&s)
                    {
                        return Err(Error::Symbol);
                    }
                    self.symbols.push(s)?;
                }
                2 => once(&mut context, text(v.bytes()?)?)?,
                3 => once(&mut version, v.u32()?)?,
                4..=7 => (),
                8 => {
                    let k = public_key(v.bytes()?, token.allowed)?;
                    if self.keys.slice(self.keys.since(keys)).contains(&k) {
                        return Err(Error::Symbol);
                    }
                    self.keys.push(k)?;
                }
                _ => return Err(Error::Unsupported),
            }
        }
        let version = version.ok_or(Error::Version)?;
        if !(3..=6).contains(&version) || (isolated && version < 5) {
            return Err(Error::Version);
        }
        let origin = 1u16 << index;
        let mut c = Context {
            token,
            symbols,
            keys,
            version,
            origin,
            trust: origin | APP | 1,
        };
        let mut mask = None;
        fields = Fields(raw);
        while let Some((id, v)) = fields.next()? {
            if id == 7 {
                *mask.get_or_insert(origin | APP) |= self.scope(c, v.bytes()?)?;
            }
        }
        if let Some(m) = mask {
            c.trust = m;
        }
        fields = Fields(raw);
        while let Some((id, v)) = fields.next()? {
            match id {
                4 => {
                    let (1, p) = Fields(v.bytes()?).single()? else {
                        return Err(Error::Malformed);
                    };
                    let pred = self.predicate(c, p.bytes()?)?;
                    if self
                        .terms
                        .slice(pred.terms)
                        .iter()
                        .any(|t| matches!(t, Term::Var(_)))
                    {
                        return Err(Error::Unbound);
                    }
                    self.facts.push(Fact { pred, origin })?;
                }
                5 => self.rule(c, v.bytes()?, false)?,
                6 => self.check(c, v.bytes()?)?,
                _ => (),
            }
        }
        // Patterns already borrow the resolved bytes. Discard local indexes.
        if isolated {
            self.symbols.len = symbols;
            self.keys.len = keys;
        }
        Ok(())
    }

    fn term(&mut self, c: Context<'_, 'a>, raw: &'a [u8], member: bool) -> Result<Term<'a>> {
        let (id, v) = Fields(raw).single()?;
        Ok(match id {
            1 if !member => {
                let n = v.u32()?;
                self.symbol(c, u64::from(n))?;
                Term::Var(n)
            }
            2 => Term::Int(v.number()? as i64), // protobuf int64 uses two's complement
            3 => Term::Str(self.symbol(c, v.number()?)?),
            4 => Term::Date(v.number()?),
            5 => Term::Bytes(v.bytes()?),
            6 => Term::Bool(match v.number()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Malformed),
            }),
            7 if !member => {
                let mut items = Fields(v.bytes()?);
                let start = self.members.len;
                let mut kind = None;
                while let Some((tag, element)) = items.next()? {
                    if tag != 1 {
                        return Err(Error::Malformed);
                    }
                    let value = self.term(c, element.bytes()?, true)?;
                    let ty = core::mem::discriminant(&value);
                    if *kind.get_or_insert(ty) != ty {
                        return Err(Error::Malformed);
                    }
                    if !self
                        .members
                        .slice(self.members.since(start))
                        .contains(&value)
                    {
                        self.members.push(value)?;
                    }
                }
                let span = self.members.since(start);
                self.members.data[span.range()].sort_unstable();
                for &prior in self.sets.all() {
                    if self.members.slice(prior) == self.members.slice(span) {
                        self.members.len = start;
                        return Ok(Term::Set(SetId(prior)));
                    }
                }
                self.sets.push(span)?;
                Term::Set(SetId(span))
            }
            8 => {
                c.require(6)?;
                if !v.bytes()?.is_empty() {
                    return Err(Error::Malformed);
                }
                Term::Null
            }
            1 | 7 => return Err(Error::Malformed),
            _ => return Err(Error::Unsupported),
        })
    }

    fn predicate(&mut self, c: Context<'_, 'a>, raw: &'a [u8]) -> Result<Pattern<'a>> {
        let start = self.terms.len;
        let mut f = Fields(raw);
        let mut name = None;
        while let Some((id, v)) = f.next()? {
            match id {
                1 => once(&mut name, self.symbol(c, v.number()?)?)?,
                2 => {
                    let t = self.term(c, v.bytes()?, false)?;
                    self.terms.push(t)?;
                }
                _ => return Err(Error::Unsupported),
            }
        }
        Ok(Pattern {
            name: name.ok_or(Error::Malformed)?,
            terms: self.terms.since(start),
        })
    }

    fn expression(&mut self, c: Context<'_, 'a>, raw: &'a [u8]) -> Result<()> {
        let start = self.ops.len;
        let mut f = Fields(raw);
        while let Some((id, v)) = f.next()? {
            if id != 1 {
                return Err(Error::Unsupported);
            }
            let (tag, data) = Fields(v.bytes()?).single()?;
            let op = match tag {
                1 => Op::Value(self.term(c, data.bytes()?, false)?),
                2 | 3 => {
                    let mut descriptor = Fields(data.bytes()?);
                    let Some((1, k)) = descriptor.next()? else {
                        return Err(Error::Malformed);
                    };
                    if descriptor.next()?.is_some() {
                        return Err(Error::Unsupported);
                    }
                    match (tag, k.u32()?) {
                        (2, n @ 0..=2) => Op::Unary(n),
                        (2, 3) => {
                            c.require(6)?;
                            Op::Unary(3)
                        }
                        (3, 8) => {
                            let Some(Op::Value(Term::Str(s))) =
                                self.ops.slice(self.ops.since(start)).last()
                            else {
                                return Err(Error::Unsupported);
                            };
                            matches::Pattern::parse(s)?;
                            Op::Binary(8)
                        }
                        (3, n @ (0..=7 | 9..=14)) => Op::Binary(n),
                        (3, n @ 17..=20) => {
                            c.require(4)?;
                            Op::Binary(n)
                        }
                        (3, n @ 21..=22) => {
                            c.require(6)?;
                            Op::Binary(n)
                        }
                        _ => return Err(Error::Unsupported),
                    }
                }
                _ => return Err(Error::Unsupported),
            };
            self.ops.push(op)?;
        }
        self.exprs.push(self.ops.since(start))
    }

    fn rule(&mut self, c: Context<'_, 'a>, raw: &'a [u8], query: bool) -> Result<()> {
        let mut f = Fields(raw);
        let (mut head, mut trust) = (None, None);
        let body = self.body.len;
        let exprs = self.exprs.len;
        while let Some((id, v)) = f.next()? {
            match id {
                1 => once(&mut head, self.predicate(c, v.bytes()?)?)?,
                2 => {
                    let pred = self.predicate(c, v.bytes()?)?;
                    self.body.push(pred)?;
                }
                3 => self.expression(c, v.bytes()?)?,
                4 => *trust.get_or_insert(c.origin | APP) |= self.scope(c, v.bytes()?)?,
                _ => return Err(Error::Unsupported),
            }
        }
        let mut rule = Rule {
            head: Some(head.ok_or(Error::Malformed)?),
            body: self.body.since(body),
            exprs: self.exprs.since(exprs),
            origin: c.origin,
            trust: trust.unwrap_or(c.trust),
        };
        self.validate_rule(rule)?;
        if query {
            rule.head = None;
        }
        self.rules.push(rule)
    }

    fn check(&mut self, c: Context<'_, 'a>, raw: &'a [u8]) -> Result<()> {
        let mut f = Fields(raw);
        let start = self.rules.len;
        let mut kind = None;
        while let Some((id, v)) = f.next()? {
            match id {
                1 => self.rule(c, v.bytes()?, true)?,
                2 => {
                    c.require(4)?;
                    once(
                        &mut kind,
                        match v.u32()? {
                            0 => CheckKind::One,
                            1 => CheckKind::All,
                            2 => {
                                c.require(6)?;
                                CheckKind::Reject
                            }
                            _ => return Err(Error::Unsupported),
                        },
                    )?;
                }
                _ => return Err(Error::Unsupported),
            }
        }
        if start == self.rules.len {
            return Err(Error::Malformed);
        }
        self.checks.push(Group {
            queries: self.rules.since(start),
            kind: kind.unwrap_or(CheckKind::One),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_and_type_contract() {
        let token = crate::verify(
            include_bytes!("../../tests/data/1.bc"),
            crate::Root::new(include_bytes!("../../tests/data/root.pub")),
            &[],
            &mut [0; 256],
        )
        .unwrap();
        let c = Context {
            token: &token,
            symbols: 0,
            keys: 0,
            origin: 1,
            version: 3,
            trust: APP | 1,
        };
        let mut w = Workspace::new();
        assert_eq!(w.term(c, &[66, 0], false), Err(Error::Version));
        assert_eq!(w.scope(c, &[8, 1]), Err(Error::Version));
        assert_eq!(w.check(c, &[16, 1]), Err(Error::Version));
        assert_eq!(
            w.check(Context { version: 5, ..c }, &[16, 2]),
            Err(Error::Version)
        );
        assert_eq!(
            w.term(c, &[58, 8, 10, 2, 16, 1, 10, 2, 48, 1], false),
            Err(Error::Malformed)
        );
        assert_eq!(w.term(c, &[24, 128, 8], false), Err(Error::Symbol));
        assert_eq!(w.term(c, &[48, 2], false), Err(Error::Malformed));
        assert_eq!(w.term(c, &[40, 0, 40, 0], false), Err(Error::Malformed));
        assert_eq!(
            w.term(
                c,
                &[16, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1],
                false
            ),
            Ok(Term::Int(-1))
        );
        assert_eq!(
            w.term(c, &[58, 4, 10, 2, 58, 0], false),
            Err(Error::Malformed)
        );
    }
}
