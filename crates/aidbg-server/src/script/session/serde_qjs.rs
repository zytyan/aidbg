use rquickjs::{Array, BigInt, Ctx, FromJs, IntoJs, Object, TypedArray, Value};
use serde::{Serialize, de, ser};
use std::fmt;

#[derive(Debug)]
enum Error {
    Js(rquickjs::Error),
    Message(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Js(e) => e.fmt(f),
            Self::Message(m) => f.write_str(m),
        }
    }
}
impl std::error::Error for Error {}
impl ser::Error for Error {
    fn custom<T: fmt::Display>(m: T) -> Self {
        Self::Message(m.to_string())
    }
}
impl de::Error for Error {
    fn custom<T: fmt::Display>(m: T) -> Self {
        Self::Message(m.to_string())
    }
}
impl From<rquickjs::Error> for Error {
    fn from(e: rquickjs::Error) -> Self {
        Self::Js(e)
    }
}
impl Error {
    fn throw(self, ctx: &Ctx<'_>) -> rquickjs::Error {
        match self {
            Self::Js(e) => e,
            Self::Message(m) => rquickjs::Exception::throw_type(ctx, &m),
        }
    }
}
type Result<T> = std::result::Result<T, Error>;
pub(super) struct Js<T>(pub T);
impl<'js, T: Serialize> IntoJs<'js> for Js<T> {
    fn into_js(self, ctx: &Ctx<'js>) -> rquickjs::Result<Value<'js>> {
        self.0
            .serialize(Encoder(ctx.clone(), false))
            .map_err(|e| e.throw(ctx))
    }
}
#[derive(Clone)]
struct Encoder<'js>(Ctx<'js>, bool);
struct Sequence<'js> {
    enc: Encoder<'js>,
    items: Array<'js>,
    index: usize,
}
struct Record<'js> {
    enc: Encoder<'js>,
    fields: Object<'js>,
    key: Option<String>,
}
macro_rules! native {
 ($($name:ident:$ty:ty),*)=>{$(fn $name(self,v:$ty)->Result<Self::Ok>{Ok(v.into_js(&self.0)?)})*}
}
impl<'js> ser::Serializer for Encoder<'js> {
    type Ok = Value<'js>;
    type Error = Error;
    type SerializeSeq = Sequence<'js>;
    type SerializeTuple = Sequence<'js>;
    type SerializeTupleStruct = Sequence<'js>;
    type SerializeMap = Record<'js>;
    type SerializeStruct = Record<'js>;
    type SerializeTupleVariant = ser::Impossible<Self::Ok, Error>;
    type SerializeStructVariant = ser::Impossible<Self::Ok, Error>;
    fn is_human_readable(&self) -> bool {
        false
    }
    native!(serialize_bool:bool,serialize_i8:i8,serialize_i16:i16,serialize_i32:i32,serialize_u8:u8,serialize_u16:u16,serialize_u32:u32,serialize_f32:f32,serialize_f64:f64,serialize_str:&str);
    fn serialize_char(self, v: char) -> Result<Self::Ok> {
        self.serialize_str(v.encode_utf8(&mut [0; 4]))
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok> {
        if self.1 { return self.serialize_f64(v as f64); }
        Ok(BigInt::from_i64(self.0, v)?.into_value())
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok> {
        Ok(BigInt::from_u64(self.0, v)?.into_value())
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok> {
        Ok(TypedArray::new(self.0, v.to_vec())?.into_value())
    }
    fn serialize_none(self) -> Result<Self::Ok> {
        Ok(Value::new_undefined(self.0))
    }
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<Self::Ok> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<Self::Ok> {
        Ok(Value::new_null(self.0))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok> {
        self.serialize_unit()
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, v: &'static str) -> Result<Self::Ok> {
        self.serialize_str(v)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        v: &T,
    ) -> Result<Self::Ok> {
        if name == "aidbg::JsInt" {
            return v.serialize(Encoder(self.0, true));
        }
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        key: &'static str,
        v: &T,
    ) -> Result<Self::Ok> {
        let mut map = self.serialize_map(None)?;
        map.set(key, v)?;
        Ok(map.fields.into_value())
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq> {
        Ok(Sequence {
            items: Array::new(self.0.clone())?,
            enc: self,
            index: 0,
        })
    }
    fn serialize_tuple(self, n: usize) -> Result<Self::SerializeTuple> {
        self.serialize_seq(Some(n))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        n: usize,
    ) -> Result<Self::SerializeTupleStruct> {
        self.serialize_tuple(n)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap> {
        Ok(Record {
            fields: Object::new(self.0.clone())?,
            enc: self,
            key: None,
        })
    }
    fn serialize_struct(self, _: &'static str, n: usize) -> Result<Self::SerializeStruct> {
        self.serialize_map(Some(n))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant> {
        Err(Error::Message("use tagged enum".into()))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant> {
        Err(Error::Message("use tagged enum".into()))
    }
}
macro_rules! sequence {
    ($trait:ident,$method:ident) => {
        impl<'js> ser::$trait for Sequence<'js> {
            type Ok = Value<'js>;
            type Error = Error;
            fn $method<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
                self.items.set(self.index, v.serialize(self.enc.clone())?)?;
                self.index += 1;
                Ok(())
            }
            fn end(self) -> Result<Self::Ok> {
                Ok(self.items.into_value())
            }
        }
    };
}
sequence!(SerializeSeq, serialize_element);
sequence!(SerializeTuple, serialize_element);
sequence!(SerializeTupleStruct, serialize_field);
impl Record<'_> {
    fn set<T: Serialize + ?Sized>(&mut self, key: &str, v: &T) -> Result<()> {
        let value = v.serialize(self.enc.clone())?;
        self.fields.prop(
            key,
            rquickjs::object::Property::from(value)
                .enumerable()
                .writable()
                .configurable(),
        )?;
        Ok(())
    }
}
impl<'js> ser::SerializeStruct for Record<'js> {
    type Ok = Value<'js>;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, k: &'static str, v: &T) -> Result<()> {
        self.set(k, v)
    }
    fn end(self) -> Result<Self::Ok> {
        Ok(self.fields.into_value())
    }
}
impl<'js> ser::SerializeMap for Record<'js> {
    type Ok = Value<'js>;
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> Result<()> {
        self.key = Some(String::from_js(
            &self.enc.0,
            k.serialize(self.enc.clone())?,
        )?);
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::Message("missing map key".into()))?;
        self.set(&key, v)
    }
    fn end(self) -> Result<Self::Ok> {
        Ok(self.fields.into_value())
    }
}

struct Decoder<'js> {
    value: Value<'js>,
    depth: usize,
}
impl<'js, T: de::DeserializeOwned> FromJs<'js> for Js<T> {
    fn from_js(ctx: &Ctx<'js>, value: Value<'js>) -> rquickjs::Result<Self> {
        T::deserialize(Decoder { value, depth: 0 })
            .map(Js)
            .map_err(|e| e.throw(ctx))
    }
}
impl<'de> de::IntoDeserializer<'de, Error> for Decoder<'_> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}
impl<'de> de::Deserializer<'de> for Decoder<'_> {
    type Error = Error;
    fn is_human_readable(&self) -> bool {
        false
    }
    fn deserialize_option<V: de::Visitor<'de>>(self, v: V) -> Result<V::Value> {
        if self.value.is_undefined() {
            v.visit_none()
        } else {
            v.visit_some(self)
        }
    }
    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        let key = String::from_js(self.value.ctx(), self.value.clone())?;
        v.visit_enum(de::value::StringDeserializer::<Error>::new(key))
    }
    fn deserialize_any<V: de::Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let x = self.value;
        let depth = self.depth + 1;
        if depth > 64 {
            return Err(Error::Message("nested JS input exceeds limit".into()));
        }
        if x.is_null() {
            return v.visit_unit();
        }
        if x.is_undefined() {
            return v.visit_none();
        }
        if let Some(b) = x.as_bool() {
            return v.visit_bool(b);
        }
        if let Some(n) = x.as_number() {
            if n.fract() == 0. && n.abs() < (1u64 << 53) as f64 {
                return v.visit_i64(n as i64);
            }
            return v.visit_f64(n);
        }
        if let Some(s) = x.as_string() {
            return v.visit_string(s.to_string()?);
        }
        if let Some(big) = x.as_big_int() {
            // Only inline BigInts are guaranteed to fit i64. QuickJS truncates
            // heap integers on conversion, so validate their full decimal range.
            // SAFETY: x owns a live JSValue and this accessor only reads its tag.
            if unsafe { rquickjs::qjs::JS_VALUE_GET_TAG(x.as_raw()) } == rquickjs::qjs::JS_TAG_SHORT_BIG_INT {
                let n=big.clone().to_i64()?;
                return if n<0 { v.visit_i64(n) } else { v.visit_u64(n as u64) };
            }
            let s = rquickjs::Coerced::<String>::from_js(x.ctx(), x.clone())?.0;
            if let Ok(n) = s.parse::<u64>() {
                return v.visit_u64(n);
            }
            return v.visit_i64(
                s.parse()
                    .map_err(|_| Error::Message("BigInt outside 64-bit range".into()))?,
            );
        }
        if let Some(a) = x.as_array() {
            if a.len() > 1 << 20 {
                return Err(Error::Message("array too large".into()));
            }
            let rows = a
                .iter::<Value>()
                .map(|r| r.map(|value| Decoder { value, depth }))
                .collect::<rquickjs::Result<Vec<_>>>()?;
            return v.visit_seq(de::value::SeqDeserializer::new(rows.into_iter()));
        }
        if let Some(o) = x.as_object() {
            if let Some(bytes) = o.as_typed_array::<u8>() {
                return v.visit_byte_buf(
                    bytes
                        .as_bytes()
                        .ok_or_else(|| Error::Message("detached buffer".into()))?
                        .to_vec(),
                );
            }
            let mut rows = Vec::new();
            for pair in o.props::<String, Value>() {
                let (k, value) = pair?;
                if !value.is_undefined() {
                    rows.push((k, Decoder { value, depth }));
                }
            }
            return v.visit_map(de::value::MapDeserializer::new(rows.into_iter()));
        }
        Err(Error::Message("unsupported JS value".into()))
    }
    serde::forward_to_deserialize_any! {bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any}
}
#[test]
fn integer_contract() {
    use aidbg_model::{JsInt, VAddr};
    let rt = rquickjs::Runtime::new().unwrap();
    let cx = rquickjs::Context::full(&rt).unwrap();
    cx.with(|ctx| {
        let addr = Js(VAddr(u64::MAX)).into_js(&ctx).unwrap();
        assert!(addr.as_big_int().is_some());
        assert_eq!(Js::<VAddr>::from_js(&ctx, addr).unwrap().0.0, u64::MAX);
        let n = Js(JsInt::try_from((1 << 53) - 1).unwrap())
            .into_js(&ctx)
            .unwrap();
        assert!(n.as_number().is_some());
        assert_eq!(
            Js::<JsInt>::from_js(&ctx, n).unwrap().0.get(),
            (1 << 53) - 1
        );
    });
}

#[test]
fn bytes_copy_only_the_view() {
    let rt = rquickjs::Runtime::new().unwrap();
    let cx = rquickjs::Context::full(&rt).unwrap();
    cx.with(|ctx| {
        let view = ctx.eval("Uint8Array.of(1,2,3,4).subarray(1,3)").unwrap();
        let bytes = Js::<aidbg_model::Bytes>::from_js(&ctx, view).unwrap();
        assert_eq!(bytes.0.0, [2, 3]);
        let out = bytes.into_js(&ctx).unwrap();
        assert_eq!(
            out.as_object()
                .unwrap()
                .as_typed_array::<u8>()
                .unwrap()
                .as_bytes()
                .unwrap(),
            [2, 3]
        );
    });
}

#[test]
fn typed_host_contract() {
    use super::target::api::{ReadArgs, Argument};
    let rt = rquickjs::Runtime::new().unwrap();
    let cx = rquickjs::Context::full(&rt).unwrap();
    cx.with(|ctx| {
        let input = ctx.eval("({address:0xffffffffffffffffn,length:2})").unwrap();
        let Js(args) = Js::<ReadArgs>::from_js(&ctx, input).unwrap();
        assert_eq!(args.address.0, u64::MAX);
        let input = ctx.eval("({kind:'i16',bytes:Uint8Array.of(3,4)})").unwrap();
        assert_eq!(Js::<Argument>::from_js(&ctx, input).unwrap().0.bytes.0, [3, 4]);
        assert!(Js(None::<aidbg_model::VAddr>).into_js(&ctx).unwrap().is_undefined());
        assert!(
            Js(aidbg_model::VarValue::Unavailable)
                .into_js(&ctx)
                .unwrap()
                .is_null()
        );
        let signed = Js(i64::MIN).into_js(&ctx).unwrap();
        assert!(signed.as_big_int().is_some());
        assert_eq!(Js::<i64>::from_js(&ctx, signed).unwrap().0, i64::MIN);
        for bad in [
            "({length:2})",
            "({address:1n,length:-1})",
            "({address:1n<<64n,length:1})",
        ] {
            assert!(Js::<ReadArgs>::from_js(&ctx, ctx.eval(bad).unwrap()).is_err());
            ctx.catch();
        }
    });
}

#[test]
fn positional_unions_preserve_input_kind() {
    use super::{host::Signal, target::api::{At, Selector}};
    let rt = rquickjs::Runtime::new().unwrap();
    let cx = rquickjs::Context::full(&rt).unwrap();
    cx.with(|ctx| {
        assert!(matches!(ctx.eval::<Js<At>, _>("42n").unwrap().0, At::Address(42)));
        for name in ["42", "0x2a", "fixture_stop"] {
            assert!(matches!(ctx.eval::<Js<At>, _>(format!("'{name}'")).unwrap().0, At::Name(s) if s == name));
        }
        assert_eq!(ctx.eval::<Js<aidbg_model::VAddr>, _>("'0x2a'").unwrap().0.0, 42);
        assert!(matches!(ctx.eval::<Js<Signal>, _>("9").unwrap().0, Signal::Number(9)));
        assert!(matches!(ctx.eval::<Js<Signal>, _>("'SIGTERM'").unwrap().0, Signal::Name(s) if s == "SIGTERM"));
        assert!(matches!(ctx.eval::<Js<Selector>, _>("42").unwrap().0, Selector::Thread(42)));
        assert!(matches!(ctx.eval::<Js<Selector>, _>("'all'").unwrap().0, Selector::All(_)));
        for bad in ["'42'", "true", "1.5", "2**31", "null"] {
            assert!(ctx.eval::<Js<Selector>, _>(bad).is_err(), "{bad}");
            ctx.catch();
        }
    });
}

#[test]
fn register_input_distinguishes_small_bigints_numbers_and_bytes() {
    use super::target::api::Register;
    let rt = rquickjs::Runtime::new().unwrap();
    let cx = rquickjs::Context::full(&rt).unwrap();
    cx.with(|ctx| {
        assert!(matches!(ctx.eval::<Js<Register>, _>("42n").unwrap().0, Register::Word(a) if a.0 == 42));
        assert!(matches!(ctx.eval::<Js<Register>, _>("42").unwrap().0, Register::Number(42)));
        assert!(matches!(ctx.eval::<Js<Register>, _>("Uint8Array.of(42)").unwrap().0, Register::Vector(v) if v.0 == [42]));
        for bad in ["'42'", "'0x2a'", "[42]", "new Int8Array(16)", "-1", "-1n", "1.5", "2**32", "1n<<64n"] {
            assert!(ctx.eval::<Js<Register>, _>(bad).is_err(), "{bad}");
            ctx.catch();
        }
    });
}
