//! The supported schema uses varints and length-delimited fields only.
use crate::{Error, Result};

#[derive(Clone, Copy)]
pub(crate) enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}
impl<'a> Value<'a> {
    pub fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Self::Bytes(b) => Ok(b),
            _ => Err(Error::Malformed),
        }
    }
    pub fn number(self) -> Result<u64> {
        match self {
            Self::Number(v) => Ok(v),
            _ => Err(Error::Malformed),
        }
    }
    pub fn u32(self) -> Result<u32> {
        self.number()?.try_into().map_err(|_| Error::Malformed)
    }
    pub fn array<const N: usize>(self) -> Result<&'a [u8; N]> {
        self.bytes()?.try_into().map_err(|_| Error::Malformed)
    }
}

pub(crate) fn once<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.is_some() {
        return Err(Error::Malformed);
    }
    *slot = Some(value);
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct Fields<'a>(pub &'a [u8]);
impl<'a> Fields<'a> {
    fn varint(&mut self) -> Result<u64> {
        let mut v = 0;
        for i in 0..10 {
            let (&b, tail) = self.0.split_first().ok_or(Error::Malformed)?;
            self.0 = tail;
            if (i == 9 && b > 1) || (i > 0 && b == 0) {
                return Err(Error::Malformed);
            }
            v |= u64::from(b & 127) << (7 * i);
            if b < 128 {
                return Ok(v);
            }
        }
        Err(Error::Malformed)
    }
    pub fn next(&mut self) -> Result<Option<(u32, Value<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = u32::try_from(self.varint()?).map_err(|_| Error::Malformed)?;
        if tag < 8 {
            return Err(Error::Malformed);
        }
        let value = match tag & 7 {
            0 => Value::Number(self.varint()?),
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| Error::Malformed)?;
                let (data, tail) = self.0.split_at_checked(len).ok_or(Error::Malformed)?;
                self.0 = tail;
                Value::Bytes(data)
            }
            _ => return Err(Error::Malformed),
        };
        Ok(Some((tag >> 3, value)))
    }
    pub fn single(mut self) -> Result<(u32, Value<'a>)> {
        let f = self.next()?.ok_or(Error::Malformed)?;
        if self.0.is_empty() {
            Ok(f)
        } else {
            Err(Error::Malformed)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        for raw in [
            &[0][..],
            &[8, 128],
            &[8, 128, 0],
            &[10, 3, 1],
            &[255; 12],
            &[8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        ] {
            assert!(Fields(raw).next().is_err());
        }
        assert_eq!(
            Fields(&[8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1])
                .single()
                .unwrap()
                .1
                .number(),
            Ok(u64::MAX)
        );
    }
}
