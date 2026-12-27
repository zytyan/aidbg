//! Layout facts exchanged by a C frontend and a target type snapshot.
//! Handles have no meaning outside the provider that issued them.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Hash)]
pub enum TypeName { Typedef, Struct, Union, Cpp }

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u32)]
pub enum Scalar { Void=10, Bool, Char, SignedChar, UnsignedChar, Short, UShort, Int, UInt,
                  Long, ULong, LongLong, ULongLong, Float, Double }

#[derive(Clone,Copy,Debug,Default)]
pub struct Qualifiers { pub constant:bool, pub volatile:bool, pub atomic:bool }

#[derive(Clone,Copy,Debug)]
pub enum Shape {
    Scalar(Scalar),
    Pointer(u32),
    /// An opaque pointee. Function-pointer values can be inspected but
    /// provide no prototype for native dispatch.
    Subroutine,
    Array{element:u32,count:u32},
    Alias(u32),
    Record{union:bool,size:u32,align:Option<u32>},
}

#[derive(Clone,Copy,Debug)]
pub struct Field {
    pub ty:u32,
    pub bit_offset:u64,
    pub bit_width:Option<u32>,
}
