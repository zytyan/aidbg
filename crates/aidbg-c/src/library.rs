//! Checked freestanding LP64 operations. Match both name and call ABI before
//! lowering. A mismatched declaration must not change the execution side.
use crate::Abi;
use Abi::{Int,UInt,Float,Pointer};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Library {
    Strlen, Strnlen, Strcmp, Strncmp, Strchr, Strrchr, Strstr, Memchr,
    Strcpy, Strncpy, Strcat, Atoi, Strtol, Strtoul,
    Time, Clock, Nanosleep, Sleep(u64),
    Character(Character), Abs(u32), Swap(u32), Popcount, Clz(u32), Ctz,
    Math(Math,bool), IsNan, IsInf, IsFinite, Infinity, Nan,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Character {
    Alnum, Alpha, Blank, Cntrl, Digit, Graph, Lower, Print, Punct, Space, Upper, Xdigit,
    ToUpper, ToLower,
}

impl Character {
    pub(crate) fn apply(self,value:u64)->u64 {
        use Character::*;
        // C locale. EOF is distinct from the unsigned char range.
        if value as i32 == -1 {return if matches!(self,ToUpper|ToLower){u64::MAX}else{0}}
        let b=value as u8;
        match self {
            Alnum=>b.is_ascii_alphanumeric(), Alpha=>b.is_ascii_alphabetic(),
            Blank=>matches!(b,b' '|b'\t'), Cntrl=>b.is_ascii_control(),
            Digit=>b.is_ascii_digit(), Graph=>b.is_ascii_graphic(),
            Lower=>b.is_ascii_lowercase(), Print=>matches!(b,32..=126),
            Punct=>b.is_ascii_punctuation(), Space=>space(b),
            Upper=>b.is_ascii_uppercase(), Xdigit=>b.is_ascii_hexdigit(),
            ToUpper=>return b.to_ascii_uppercase() as u64,
            ToLower=>return b.to_ascii_lowercase() as u64,
        }.into()
    }
}
fn space(b:u8)->bool {matches!(b,b' '|b'\t'..=b'\r')}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Math { Sqrt, Fabs, Floor, Ceil, Round }

impl Math {
    pub(crate) fn apply(self,bits:u64,single:bool)->u64 {
        let x=if single {f32::from_bits(bits as u32) as f64}else{f64::from_bits(bits)};
        let y=match self {
            Self::Sqrt=>x.sqrt(), Self::Fabs=>x.abs(), Self::Floor=>x.floor(),
            Self::Ceil=>x.ceil(), Self::Round=>x.round(),
        };
        if single {(y as f32).to_bits() as u64}else{y.to_bits()}
    }
}

const I:Abi=Int(4);
const U:Abi=UInt(4);
const Z:Abi=UInt(8);
const L:Abi=Int(8);
const P:Abi=Pointer(1);
const V:Abi=Pointer(0);
const D:Abi=Float(8);
const F:Abi=Float(4);
const TS:Abi=Pointer(16);

impl Library {
    pub(crate) fn lookup(name:&str,builtin:bool)->Option<(Self,Abi,&'static [Abi])>{
        use Library::*;
        use self::Character::*;
        Some(match name {
            "strlen"=>(Strlen,Z,&[P]), "strnlen"=>(Strnlen,Z,&[P,Z]),
            "strcmp"=>(Strcmp,I,&[P,P]), "strncmp"=>(Strncmp,I,&[P,P,Z]),
            "strchr"=>(Strchr,P,&[P,I]), "strrchr"=>(Strrchr,P,&[P,I]),
            "strstr"=>(Strstr,P,&[P,P]), "memchr"=>(Memchr,V,&[V,I,Z]),
            "strcpy"=>(Strcpy,P,&[P,P]), "strncpy"=>(Strncpy,P,&[P,P,Z]),
            "strcat"=>(Strcat,P,&[P,P]), "atoi"=>(Atoi,I,&[P]),
            "strtol"|"strtoll"=>(Strtol,L,&[P,Pointer(8),I]),
            "strtoul"|"strtoull"=>(Strtoul,Z,&[P,Pointer(8),I]),
            "time"=>(Time,L,&[Pointer(8)]), "clock_gettime"=>(Clock,I,&[I,TS]),
            "sleep"=>(Sleep(1_000_000_000),U,&[U]), "usleep"=>(Sleep(1_000),I,&[U]),
            "nanosleep"=>(Nanosleep,I,&[TS,TS]),
            "isalnum"=>(Character(Alnum),I,&[I]), "isalpha"=>(Character(Alpha),I,&[I]),
            "isblank"=>(Character(Blank),I,&[I]), "iscntrl"=>(Character(Cntrl),I,&[I]),
            "isdigit"=>(Character(Digit),I,&[I]), "isgraph"=>(Character(Graph),I,&[I]),
            "islower"=>(Character(Lower),I,&[I]), "isprint"=>(Character(Print),I,&[I]),
            "ispunct"=>(Character(Punct),I,&[I]), "isspace"=>(Character(Space),I,&[I]),
            "isupper"=>(Character(Upper),I,&[I]), "isxdigit"=>(Character(Xdigit),I,&[I]),
            "toupper"=>(Character(ToUpper),I,&[I]), "tolower"=>(Character(ToLower),I,&[I]),
            "htons"|"ntohs"=>(Swap(16),UInt(2),&[UInt(2)]),
            "htonl"|"ntohl"=>(Swap(32),U,&[U]),
            "bswap16" if builtin=>(Swap(16),UInt(2),&[UInt(2)]),
            "bswap32" if builtin=>(Swap(32),U,&[U]),
            "bswap64" if builtin=>(Swap(64),Z,&[Z]),
            "popcount" if builtin=>(Popcount,I,&[U]),
            "popcountl"|"popcountll" if builtin=>(Popcount,I,&[Z]),
            "clz" if builtin=>(Clz(32),I,&[U]),
            "clzl"|"clzll" if builtin=>(Clz(64),I,&[Z]),
            "ctz" if builtin=>(Ctz,I,&[U]),
            "ctzl"|"ctzll" if builtin=>(Ctz,I,&[Z]),
            "abs"=>(Abs(32),I,&[I]), "labs"|"llabs"=>(Abs(64),L,&[L]),
            "isnan"=>(IsNan,I,&[D]), "isinf"=>(IsInf,I,&[D]), "isfinite"=>(IsFinite,I,&[D]),
            "inff"|"huge_valf" if builtin=>(Infinity,F,&[]),
            "nanf" if builtin=>(Nan,F,&[P]),
            _=>{
                use self::Math::*;
                let f=name.ends_with('f');
                let op=match name.strip_suffix('f').unwrap_or(name){
                    "sqrt"=>Sqrt,"fabs"=>Fabs,"floor"=>Floor,"ceil"=>Ceil,"round"=>Round,
                    _=>return None,
                };
                if f {(Math(op,true),F,&[F])}else{(Math(op,false),D,&[D])}
            }
        })
    }
}

// LP64 strto* in the C locale. Consume all valid digits on overflow so
// endptr still identifies the first unconsumed byte. No host errno or locale.
pub(crate) fn parse_number(bytes:&[u8],mut base:u32,signed:bool)->(u64,usize) {
    let mut i=bytes.iter().take_while(|&&b|space(b)).count();
    let neg=bytes.get(i)==Some(&b'-');
    if matches!(bytes.get(i),Some(b'-'|b'+')) {i+=1;}
    if matches!(base,0|16) && bytes.get(i)==Some(&b'0')
        && matches!(bytes.get(i+1),Some(b'x'|b'X')) && bytes.get(i+2).is_some_and(u8::is_ascii_hexdigit) {
        base=16;
        i+=2;
    } else if base==0 {
        base=if bytes.get(i)==Some(&b'0'){8}else{10};
    }
    let first=i;
    let mut value=Some(0u64);
    while let Some(&b)=bytes.get(i) {
        let Some(d)=(b as char).to_digit(base) else{break};
        value=value.and_then(|x|x.checked_mul(base.into())?.checked_add(d.into()));
        i+=1;
    }
    if i==first {return (0,0)}
    let limit=if signed {i64::MAX as u64+u64::from(neg)}else{u64::MAX};
    let Some(value)=value.filter(|&n|n<=limit) else{return (limit,i)};
    (if neg {value.wrapping_neg()}else{value},i)
}
