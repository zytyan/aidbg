//! Values in the VM are target bits. Signed narrow integers are sign extended
//! in registers; loads, casts, native returns and arithmetic share this rule.
use crate::{Error,Result,frontend::{Kind,Ty}};

pub(crate) fn extend(word:u64,bits:u32,signed:bool)->u64 {
    if bits>=64 {return word;}
    if bits==0 {return 0;}
    let shift=64-bits;
    if signed {(((word<<shift) as i64)>>shift) as u64} else {(word<<shift)>>shift}
}

pub(crate) fn to_float(value:u64,ty:Ty)->f64 {
    match (ty.kind,ty.size) {
        (Kind::Float,4)=>f32::from_bits(value as u32) as f64,
        (Kind::Float,_)=>f64::from_bits(value),
        (Kind::Signed,_)=>value as i64 as f64,
        _=>value as f64,
    }
}

pub(crate) fn float_bits(value:f64,ty:Ty)->u64 {
    if ty.size==4 {(value as f32).to_bits() as u64} else {value.to_bits()}
}

pub(crate) fn cast(value:u64,from:Ty,to:Ty)->Result<u64> {
    if to.kind==Kind::Void {return Ok(0);}
    if to.kind==Kind::Bool {
        return Ok(if from.float() {to_float(value,from)!=0.0} else {value!=0} as u64);
    }
    if to.float() {
        // Converting a 64-bit integer through f64 can land exactly halfway
        // between two f32 values and round a second time in the wrong direction.
        if to.size==4 && !from.float() {
            let f=if from.signed() {value as i64 as f32} else {value as f32};
            return Ok(f.to_bits() as u64);
        }
        return Ok(float_bits(to_float(value,from),to));
    }
    if from.float() {
        let f=to_float(value,from).trunc();
        let range=2.0f64.powi((8*to.size-u32::from(to.signed())) as i32);
        if !f.is_finite() || f>=range || f<if to.signed(){-range}else{0.0} {
            return Err(Error::new("C_RANGE",0,"floating conversion outside the integer range"));
        }
        return Ok(if to.signed() {f as i64 as u64} else {f as u64});
    }
    Ok(extend(value,8*to.size,to.signed()))
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub(crate) enum Math { Add,Sub,Mul,Div,Rem,And,Or,Xor,Shl,Shr,Eq,Ne,Lt,Le,Gt,Ge }
impl Math {
    pub fn parse(tag:&str)->Option<Self> {
        use Math::*;
        Some(match tag {
            "add_expr"|"add_assign_expr"=>Add, "sub_expr"|"sub_assign_expr"=>Sub,
            "mul_expr"|"mul_assign_expr"=>Mul, "div_expr"|"div_assign_expr"=>Div, "mod_expr"|"mod_assign_expr"=>Rem,
            "bit_and_expr"|"bit_and_assign_expr"=>And, "bit_or_expr"|"bit_or_assign_expr"=>Or, "bit_xor_expr"|"bit_xor_assign_expr"=>Xor,
            "shl_expr"|"shl_assign_expr"=>Shl,"shr_expr"|"shr_assign_expr"=>Shr,
            "equal_expr"=>Eq,"not_equal_expr"=>Ne,"less_than_expr"=>Lt,"less_than_equal_expr"=>Le,
            "greater_than_expr"=>Gt,"greater_than_equal_expr"=>Ge,_=>return None,
        })
    }

    pub fn float(self,a:u64,b:u64,ty:Ty)->Result<u64> {
        use Math::*;
        let (a,b)=(to_float(a,ty),to_float(b,ty));
        let value=match self {
            Eq=>return Ok(u64::from(a==b)), Ne=>return Ok(u64::from(a!=b)),
            Lt=>return Ok(u64::from(a<b)), Le=>return Ok(u64::from(a<=b)),
            Gt=>return Ok(u64::from(a>b)), Ge=>return Ok(u64::from(a>=b)),
            Add=>a+b,Sub=>a-b,Mul=>a*b,Div=>a/b,
            _=>return Err(Error::internal("unexpected floating operator")),
        };
        Ok(float_bits(value,ty))
    }
}
