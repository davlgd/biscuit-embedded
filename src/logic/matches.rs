//! A small regular language with no recursion, backtracking or allocation.
use super::{Error, Result};

#[derive(Clone, Copy, Default)]
struct Atom {
    low: u8,
    high: u8,
    repeat: bool,
}

const LIMIT: usize = 48;
pub(super) struct Pattern {
    atoms: [Atom; LIMIT],
    len: usize,
}

impl Pattern {
    pub(super) fn parse(s: &str) -> Result<Self> {
        let mut p = Self {
            atoms: [Atom::default(); LIMIT],
            len: 0,
        };
        let mut rest = s.as_bytes();
        while let Some((&c, tail)) = rest.split_first() {
            rest = tail;
            let (low, high) = match c {
                b'[' => {
                    let &[a, b'-', b, b']', ref suffix @ ..] = rest else {
                        return Err(Error::Unsupported);
                    };
                    if !a.is_ascii_alphanumeric() || !b.is_ascii_alphanumeric() || a > b {
                        return Err(Error::Unsupported);
                    }
                    rest = suffix;
                    (a, b)
                }
                b'.' | b'_' | b'-' | b'/' | b' ' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' => {
                    (c, c)
                }
                _ => return Err(Error::Unsupported),
            };
            let repeat = rest.starts_with(b"+");
            if repeat {
                rest = &rest[1..];
            }
            *p.atoms.get_mut(p.len).ok_or(Error::Limit)? = Atom { low, high, repeat };
            p.len += 1;
        }
        Ok(p)
    }

    pub(super) fn test(&self, input: &str, step: &mut impl FnMut() -> Result<()>) -> Result<bool> {
        // Bit i means a prefix ending at position i matched at this boundary.
        // Bit 0 starts a fresh, unanchored search at every character.
        if self.len == 0 {
            return Ok(true);
        }
        let mut states = 1u64;
        for c in input.chars() {
            let mut next = 1u64;
            for (i, atom) in self.atoms[..self.len].iter().enumerate() {
                step()?;
                let active = states & (1 << i) != 0 || (atom.repeat && states & (2 << i) != 0);
                let accepts = if atom.low == b'.' {
                    c != '\n'
                } else {
                    (char::from(atom.low)..=char::from(atom.high)).contains(&c)
                };
                if active && accepts {
                    next |= 2 << i;
                }
            }
            if next & (1 << self.len) != 0 {
                return Ok(true);
            }
            states = next;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search() {
        for (p, s, result) in [
            ("file[0-9]+.txt", "file1", false),
            ("file[0-9]+.txt", "xfile123.txt", true),
            ("file[0-9]+.txt", "file123étxt", true),
            ("a.a", "a\na", false),
            ("a+a", "a", false),
            ("a+a", "aaa", true),
            ("a+ab", "aaab", true),
            ("[a-z]+", "é", false),
            ("[0-9]+", "", false),
            ("", "", true),
            ("ab", "aab", true),
            ("abc", "aXbc", false),
        ] {
            assert_eq!(
                Pattern::parse(p).unwrap().test(s, &mut || Ok(())),
                Ok(result)
            );
        }
        for p in [
            "a*", "a?", "^a", "[", "[ab]", "a++", "[z-a]", "(a|b)", "[0-]", "[0-9",
        ] {
            assert!(matches!(Pattern::parse(p), Err(Error::Unsupported)));
        }
        assert!(matches!(Pattern::parse(&"a".repeat(49)), Err(Error::Limit)));
        let p = Pattern::parse("abc").unwrap();
        assert_eq!(p.test("abc", &mut || Err(Error::Work)), Err(Error::Work));
    }
}
