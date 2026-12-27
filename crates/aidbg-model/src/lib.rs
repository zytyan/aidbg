mod error;
pub mod requests;
pub use error::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

#[repr(transparent)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VAddr(pub u64);
impl VAddr {
    pub fn checked_add(self, n: u64) -> Option<Self> {
        self.0.checked_add(n).map(Self)
    }
    pub fn checked_sub(self, n: u64) -> Option<Self> {
        self.0.checked_sub(n).map(Self)
    }
    pub fn checked_add_signed(self, n: i64) -> Option<Self> {
        self.0.checked_add_signed(n).map(Self)
    }
    pub fn saturating_sub(self, n: u64) -> Self {
        Self(self.0.saturating_sub(n))
    }
    pub fn parse_hex_or_dec(s: &str) -> std::result::Result<Self, std::num::ParseIntError> {
        match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16),
            None => s.parse(),
        }
        .map(Self)
    }
}
impl fmt::Display for VAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}
impl Serialize for VAddr {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            s.serialize_u64(self.0)
        }
    }
}
impl<'de> Deserialize<'de> for VAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Address;
        impl serde::de::Visitor<'_> for Address {
            type Value = VAddr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unsigned address")
            }
            fn visit_u64<E: serde::de::Error>(self, n: u64) -> std::result::Result<VAddr, E> {
                Ok(VAddr(n))
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> std::result::Result<VAddr, E> {
                VAddr::parse_hex_or_dec(s).map_err(E::custom)
            }
        }
        d.deserialize_any(Address)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename = "aidbg::JsInt", try_from = "i64")]
pub struct JsInt(i64);
impl JsInt {
    pub fn get(self) -> i64 {
        self.0
    }
}
impl TryFrom<i64> for JsInt {
    type Error = ModelError;
    fn try_from(v: i64) -> Result<Self> {
        if v.unsigned_abs() < 1 << 53 {
            Ok(Self(v))
        } else {
            Err(ModelError::new(
                ErrorKind::InvalidInput,
                "integer outside exact JSON number range",
            ))
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypeOrigin {
    Auto,
    Global,
    Function,
    Cdef,
    Dwarf,
    Btf,
}
pub struct TypeTsDef {
    pub ty: String,
    pub definitions: String,
}
#[test]
fn bounds() {
    assert_eq!(VAddr::parse_hex_or_dec("0Xab").unwrap(), VAddr(171));
    assert!(VAddr(0).checked_add_signed(-1).is_none());
    for sign in [-1, 1] {
        assert!(JsInt::try_from(sign * ((1 << 53) - 1)).is_ok());
        assert!(JsInt::try_from(sign * (1 << 53)).is_err());
    }
}
pub mod native;
mod view;
pub use view::*;
pub mod disassembly;
pub mod session;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Tid(pub i32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ThreadKey {
    pub tid: Tid,
    pub identity: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PointId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AddrSpaceGen(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}
impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Owned;
        impl<'de> serde::de::Visitor<'de> for Owned {
            type Value = Bytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Bytes, E> {
                Ok(Bytes(v))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Bytes, A::Error> {
                let mut bytes = Vec::new();
                while let Some(b) = seq.next_element()? {
                    bytes.push(b)
                }
                Ok(Bytes(bytes))
            }
        }
        d.deserialize_byte_buf(Owned)
    }
}

pub use session::DiagnosticInfo;

impl fmt::LowerHex for VAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::LowerHex::fmt(&self.0,f) }
}
