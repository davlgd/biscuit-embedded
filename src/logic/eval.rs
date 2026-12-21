use super::*;

struct Budget(u32);
impl Budget {
    fn step(&mut self) -> Result<()> {
        self.0 = self.0.checked_sub(1).ok_or(Error::Work)?;
        Ok(())
    }
}

struct Bindings<'a> {
    slots: [(u32, Term<'a>); MAX_VARS],
    len: usize,
}
impl<'a> Bindings<'a> {
    fn lookup(&self, id: u32) -> Option<Term<'a>> {
        self.slots[..self.len]
            .iter()
            .find(|(k, _)| *k == id)
            .map(|p| p.1)
    }
    fn resolve(&self, term: Term<'a>) -> Result<Term<'a>> {
        match term {
            Term::Var(id) => self.lookup(id).ok_or(Error::Unbound),
            _ => Ok(term),
        }
    }
    fn unify(&mut self, p: Term<'a>, value: Term<'a>) -> Result<bool> {
        if let Term::Var(id) = p {
            if let Some(old) = self.lookup(id) {
                return Ok(old == value);
            }
            *self.slots.get_mut(self.len).ok_or(Error::Limit)? = (id, value);
            self.len += 1;
            return Ok(true);
        }
        Ok(p == value)
    }
}

#[derive(Clone, Copy, Default)]
struct Frame {
    cursor: u16,
    mark: usize,
    origin: u16,
}

impl<'a> Workspace<'a> {
    fn unary(&self, n: u32, x: Term<'a>) -> Result<Term<'a>> {
        use Term::*;
        Ok(match (n, x) {
            (0, Bool(b)) => Bool(!b),
            (1, t) => t,
            (2, Str(s)) => Int(s.len() as i64),
            (2, Bytes(s)) => Int(s.len() as i64),
            (2, Set(id)) => Int(id.0.range().len() as i64),
            (3, t) => Str(match t {
                Str(_) => "string",
                Int(_) => "integer",
                Date(_) => "date",
                Bool(_) => "bool",
                Bytes(_) => "bytes",
                Null => "null",
                Set(_) => "set",
                Var(_) => return Err(Error::Unbound),
            }),
            _ => return Err(Error::Expression),
        })
    }

    fn binary(&self, n: u32, x: Term<'a>, y: Term<'a>, budget: &mut Budget) -> Result<Term<'a>> {
        use Term::*;
        let same = core::mem::discriminant(&x) == core::mem::discriminant(&y);
        let integer = |v: Option<i64>| v.map(Int).ok_or(Error::Expression);
        Ok(match (n, x, y) {
            (0..=3, Int(_), Int(_)) | (0..=3, Date(_), Date(_)) => Bool(match n {
                0 => x < y,
                1 => x > y,
                2 => x <= y,
                _ => x >= y,
            }),
            (4, _, _) if same => Bool(x == y),
            (20, _, _) if same => Bool(x != y),
            (21, _, _) => Bool(x == y),
            (22, _, _) => Bool(x != y),
            (5, Str(a), Str(b)) => Bool(a.contains(b)),
            (6, Str(a), Str(b)) => Bool(a.starts_with(b)),
            (7, Str(a), Str(b)) => Bool(a.ends_with(b)),
            (5, Set(a), Set(b)) => {
                let mut ok = true;
                for item in self.members.slice(b.0) {
                    budget.step()?;
                    if !self.members.slice(a.0).contains(item) {
                        ok = false;
                        break;
                    }
                }
                Bool(ok)
            }
            (5, Set(a), Int(_) | Date(_) | Bool(_) | Str(_) | Bytes(_)) => {
                Bool(self.members.slice(a.0).contains(&y))
            }
            (8, Str(s), Str(pattern)) => {
                let pattern = matches::Pattern::parse(pattern)?;
                Bool(pattern.test(s, &mut || budget.step())?)
            }
            (9, Int(a), Int(b)) => integer(a.checked_add(b))?,
            (9, Str(_), Str(_)) => return Err(Error::Unsupported),
            (10, Int(a), Int(b)) => integer(a.checked_sub(b))?,
            (11, Int(a), Int(b)) => integer(a.checked_mul(b))?,
            (12, Int(a), Int(b)) => integer(a.checked_div(b))?,
            (13, Bool(a), Bool(b)) => Bool(a && b),
            (14, Bool(a), Bool(b)) => Bool(a || b),
            (17, Int(a), Int(b)) => Int(a & b),
            (18, Int(a), Int(b)) => Int(a | b),
            (19, Int(a), Int(b)) => Int(a ^ b),
            _ => return Err(Error::Expression),
        })
    }

    fn conditions(
        &self,
        r: Rule<'a>,
        bindings: &Bindings<'a>,
        budget: &mut Budget,
    ) -> Result<bool> {
        for &expr in self.exprs.slice(r.exprs) {
            let mut stack = [Term::Null; MAX_STACK];
            let mut depth = 0usize;
            // validate_rule checks the complete stack effect before the first join.
            for op in self.ops.slice(expr) {
                budget.step()?;
                match *op {
                    Op::Value(t) => {
                        stack[depth] = bindings.resolve(t)?;
                        depth += 1;
                    }
                    Op::Unary(n) => stack[depth - 1] = self.unary(n, stack[depth - 1])?,
                    Op::Binary(n) => {
                        depth -= 1;
                        stack[depth - 1] =
                            self.binary(n, stack[depth - 1], stack[depth], budget)?;
                    }
                }
            }
            match stack[0] {
                Term::Bool(false) => return Ok(false),
                Term::Bool(true) => (),
                _ => return Err(Error::Expression),
            }
        }
        Ok(true)
    }

    fn derive(
        &mut self,
        head: Pattern<'a>,
        origin: u16,
        env: &Bindings<'a>,
        budget: &mut Budget,
    ) -> Result<()> {
        // Equal predicates from different sets of origins are distinct proofs.
        for f in self.facts.all() {
            budget.step()?;
            if f.origin != origin
                || f.pred.name != head.name
                || f.pred.terms.range().len() != head.terms.range().len()
            {
                continue;
            }
            let mut equal = true;
            for (p, v) in self
                .terms
                .slice(head.terms)
                .iter()
                .zip(self.terms.slice(f.pred.terms))
            {
                budget.step()?;
                if env.resolve(*p)? != *v {
                    equal = false;
                    break;
                }
            }
            if equal {
                return Ok(());
            }
        }
        let start = self.terms.len;
        for i in head.terms.range() {
            budget.step()?;
            self.terms.push(env.resolve(self.terms.data[i])?)?;
        }
        self.facts.push(Fact {
            origin,
            pred: Pattern {
                name: head.name,
                terms: self.terms.since(start),
            },
        })
    }

    /// Iterative depth-first join. A frame stores the state before trying
    /// the next fact, including the point to which bindings must roll back.
    fn join(&mut self, r: Rule<'a>, limit: u16, all: bool, budget: &mut Budget) -> Result<bool> {
        let mut frames = [Frame::default(); MAX_JOIN + 1];
        let mut env = Bindings {
            slots: [(0, Term::Null); MAX_VARS],
            len: 0,
        };
        frames[0].origin = r.origin;
        let mut depth = 0;
        let mut found = false;
        loop {
            budget.step()?;
            let frame = frames[depth];
            env.len = frame.mark;
            if depth == r.body.range().len() {
                let ok = self.conditions(r, &env, budget)?;
                if let Some(head) = r.head {
                    if ok {
                        self.derive(head, frame.origin, &env, budget)?;
                    }
                } else if all {
                    if !ok {
                        return Ok(false);
                    }
                    found = true;
                } else if ok {
                    return Ok(true);
                }
            } else if frame.cursor < limit {
                frames[depth].cursor += 1;
                let fact = self.facts.data[usize::from(frame.cursor)];
                if fact.origin & !r.trust != 0 {
                    continue;
                }
                let p = self.body.data[usize::from(r.body.start) + depth];
                if p.name != fact.pred.name
                    || p.terms.range().len() != fact.pred.terms.range().len()
                {
                    continue;
                }
                let mut matches = true;
                for (&pat, &value) in self
                    .terms
                    .slice(p.terms)
                    .iter()
                    .zip(self.terms.slice(fact.pred.terms))
                {
                    budget.step()?;
                    if !env.unify(pat, value)? {
                        matches = false;
                        break;
                    }
                }
                if matches {
                    depth += 1;
                    frames[depth] = Frame {
                        cursor: 0,
                        mark: env.len,
                        origin: frame.origin | fact.origin,
                    };
                }
                continue;
            }
            if depth == 0 {
                return Ok(found);
            }
            depth -= 1;
        }
    }

    fn matches_group(&mut self, g: Group, budget: &mut Budget) -> Result<bool> {
        for i in g.queries.range() {
            if self.join(
                self.rules.data[i],
                self.facts.len,
                g.kind == CheckKind::All,
                budget,
            )? {
                return Ok(g.kind != CheckKind::Reject);
            }
        }
        Ok(g.kind == CheckKind::Reject)
    }

    pub(super) fn evaluate(&mut self, policies: &[(Effect, Group)], max: u32) -> Result<Decision> {
        let mut budget = Budget(max);
        // All rules in a round see the same prefix. Every non-final round
        // appends at least one fact, so the fact pool also bounds rounds.
        loop {
            let before = self.facts.len;
            for i in 0..self.rules.all().len() {
                let r = self.rules.data[i];
                if r.head.is_some() {
                    self.join(r, before, false, &mut budget)?;
                }
            }
            if before == self.facts.len {
                break;
            }
        }
        for check in 0..self.checks.all().len() {
            if !self.matches_group(self.checks.data[check], &mut budget)? {
                return Ok(Decision::FailedCheck { check });
            }
        }
        for (policy, &(effect, g)) in policies.iter().enumerate() {
            if self.matches_group(g, &mut budget)? {
                return Ok(match effect {
                    Effect::Allow => Decision::Allow { policy },
                    Effect::Deny => Decision::Deny { policy },
                });
            }
        }
        Ok(Decision::NoMatch)
    }
}
