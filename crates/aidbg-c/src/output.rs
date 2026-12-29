//! Compile format strings before any target effects. Keep bytes until the
//! output boundary: %.Ns counts bytes, putchar can write a partial UTF-8 glyph.
use aidbg_expr::printf::{Part,parse_format as parse};
use crate::{Error,Result,frontend::{Id,Tree,Node},module::literal};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Stream { Out, Err }
#[derive(Debug)]
pub(crate) struct Output {
    pub stream:Stream,
    parts:Vec<Part>,
    literals:Vec<Option<Vec<u8>>>,
    putchar:bool,
}

fn invalid(pos:u32,detail:impl Into<String>)->Error {Error::new("C_FORMAT",pos,detail)}

fn stream(t:&Tree,id:Id,pos:u32,local:impl Fn(u32)->bool)->Result<Stream> {
    let mut a=&t[id];
    while matches!(a.tag(),"read"|"convert") {a=&t[a.child()];}
    if local(a.key) {return Err(invalid(pos,"local variable hides the debugger stream. Use the original stdout or stderr."))}
    match (a.tag(),a.name()) {
        ("decl_ref_expr","stdout")=>Ok(Stream::Out),
        ("decl_ref_expr","stderr")=>Ok(Stream::Err),
        _=>Err(invalid(pos,"use the debugger stream stdout or stderr directly")),
    }
}

pub(crate) fn flush_stream(t:&Tree,n:&Node,local:impl Fn(u32)->bool)->Result<Option<Stream>> {
    let [_,id]=n.kids.as_slice() else{return Err(invalid(n.pos,"use fflush(stdout), fflush(stderr) or fflush(NULL)"))};
    if crate::module::constant(t,*id)==Some(0) {return Ok(None)}
    stream(t,*id,n.pos,local).map(Some)
}

impl Output {
    /// The query compiler supplies the conversions, including exact scalar
    /// widths. No part of the command text is used as a printf format.
    pub(crate) fn inspection(fmt:&str,count:usize)->Result<Self> {
        let (parts,slots)=parse(fmt).map_err(Error::internal)?;
        if slots!=count {return Err(Error::internal("inconsistent inspection layout"))}
        Ok(Self{stream:Stream::Out,parts,literals:vec![None;count],putchar:false})
    }

    pub(super) fn prepare(name:&str,t:&Tree,pos:u32,mut args:&[Id],local:impl Fn(u32)->bool)->Result<(Self,Vec<Id>)> {
        let stream_id=match name {
            "fprintf"=>args.split_off_first(),
            "fputs"=>args.split_off_last(),
            _=>None,
        };
        let stream=if let Some(&id)=stream_id {
            stream(t,id,pos,local)?
        } else {Stream::Out};
        let fmt=match name {
            "puts"=>"%s\n","fputs"=>"%s","putchar"=>"%c",
            _=>{
                let Some(&id)=args.split_off_first() else{return Err(invalid(pos,"missing format string"));};
                let text=literal(t,id).ok_or_else(||invalid(pos,format!("{name} needs a literal format string")))?;
                std::str::from_utf8(text.split(|c|*c==0).next().unwrap()).map_err(|_|invalid(pos,"invalid UTF-8 format"))?
            }
        };
        let (parts,count)=parse(fmt).map_err(|s|invalid(pos,s))?;
        if args.len()!=count {
            return Err(invalid(pos,format!("expected {count} arguments after the format, got {}",args.len())));
        }
        let mut literals=Vec::new();
        let mut values=Vec::new();
        // Count actual C arguments separately from conversions. A literal
        // string consumes a C argument but no VM register. Each '*' uses both.
        let mut actual=0;
        for part in &parts {
            let Part::Slot{kind,bits,flags,precision,length,dynamic_width,dynamic_precision,..}=part else{continue};
            for star in [*dynamic_width,*dynamic_precision] {
                if !star {continue;}
                let id=args[actual];
                actual+=1;
                let ty=t[id].ty;
                if !ty.signed() || ty.size!=4 {
                    return Err(invalid(pos,format!("printf * argument {actual} must be an int. For a buffer use printf(\"%.*s\", (int)sizeof buf, buf).")));
                }
                values.push(id);
            }
            let id=args[actual];
            actual+=1;
            let arg=&t[id];
            let ty=arg.ty;
            let valid=match kind {
                's'=>ty.byte_pointer() && *bits==32,
                'p'=>ty.ptr() && *bits==32,
                'c'=>ty.integer() && ty.size<=4 && *bits==32 && precision.is_none(),
                'f'|'e'|'g'|'F'|'E'|'G'=>ty.float() && ty.size==8 && matches!(*length,""|"l"),
                _=>ty.integer() && ty.size*8==(*bits).max(32),
            };
            let allowed=match kind {
                's'|'c'=>"-", 'p'|'u'=>"-0", 'd'|'i'=>"-0+ ", 'o'|'x'|'X'=>"-0#", _=>"-0+ #",
            };
            if !valid {
                if ty.integer() && matches!(ty.size,4|8) && matches!(kind,'d'|'i'|'u'|'x'|'X'|'o') {
                    let width=ty.size*8;
                    let prefix=if width==64{"l"}else{""};
                    let letter=match kind{'x'|'X'|'o'=>*kind,_ if ty.signed()=>'d',_=>'u'};
                    return Err(invalid(pos,format!("printf value {actual} is a {width}-bit integer. Use %{prefix}{letter} for this width or explicitly cast the value to match %{length}{kind}.")));
                }
                return Err(invalid(pos,format!("argument {actual} does not match %{length}{kind}. Check the format or cast explicitly.")));
            }
            if flags.chars().any(|c|!allowed.contains(c)) {
                return Err(invalid(pos,format!("flags {flags:?} do not match %{length}{kind}. Allowed flags are {allowed:?}.")));
            }
            let bytes=if *kind=='s' {literal(t,id).map(<[u8]>::to_vec)} else {None};
            if precision.is_none() && bytes.as_ref().is_some_and(|b|b.len()>4096 && !b[..=4096].contains(&0)) {
                return Err(invalid(pos,"string exceeds 4096 bytes. Use a bounded %.Ns conversion."));
            }
            if bytes.is_none() {values.push(id);}
            literals.push(bytes);
        }
        Ok((Self{stream,parts,literals,putchar:name=="putchar"},values))
    }

    pub fn render(&self,values:&[u64],mut string:impl FnMut(usize,Option<usize>)->Result<Vec<u8>>)->Result<(Vec<u8>,u64)> {
        let mut out=Vec::new();
        let mut index=0;
        let mut arg=0;
        for part in &self.parts {
            match part {
                Part::Text(text)=>out.extend_from_slice(text.as_bytes()),
                Part::Slot{kind,flags,width,precision,bits,dynamic_width,dynamic_precision,..}=>{
                    let literal=&self.literals[index];
                    index+=1;
                    let mut next_int=||{arg+=1;values[arg-1] as i32};
                    let mut left=flags.contains('-');
                    let width=if *dynamic_width {
                        let w=next_int();
                        left|=w<0;
                        w.unsigned_abs() as usize
                    } else {*width};
                    // A negative precision restores the default, including
                    // the terminator requirement for an unbounded %s.
                    let precision=if *dynamic_precision {usize::try_from(next_int()).ok()} else {*precision};
                    if width>4096 || precision.is_some_and(|p|p>4096) {
                        return Err(invalid(0,"printf width and precision limited to 4096"));
                    }
                    let i=arg;
                    let word=if literal.is_none() {arg+=1;values[i]} else {0};
                    let mut prefix="";
                    let mut can_pad_zero=precision.is_none();
                    let mut body=match kind {
                        's'=>match literal {
                            Some(bytes)=>{
                                if precision.is_none() && bytes.len()>4096 && !bytes[..=4096].contains(&0) {
                                    return Err(invalid(0,"string exceeds 4096 bytes. Use a bounded %.Ns conversion."));
                                }
                                bytes.iter().copied().take(precision.unwrap_or(4096)).take_while(|&c|c!=0).collect()
                            }
                            None if precision==Some(0)=>vec![],
                            None=>string(i,precision)?,
                        },
                        'c'=>vec![word as u8],
                        'f'|'e'|'g'|'F'|'E'|'G'=>{
                            let x=f64::from_bits(word);
                            prefix=sign(x.is_sign_negative(),flags);
                            can_pad_zero=x.is_finite();
                            float(x.abs(),*kind,precision.unwrap_or(6),flags.contains('#')).into_bytes()
                        }
                        'p' if word==0=>{can_pad_zero=false;b"(nil)".to_vec()},
                        _=>{
                            let bits=if *kind=='p' {64}else{*bits};
                            let x=crate::numeric::extend(word,bits,false);
                            let mut digits=match kind {
                                'i'|'d'=>{
                                    let val=crate::numeric::extend(word,bits,true) as i64;
                                    prefix=sign(val<0,flags);
                                    val.unsigned_abs().to_string()
                                }
                                'x'|'X'|'p'=>{
                                    if *kind=='p' || x!=0 && flags.contains('#') {prefix=if *kind=='X' {"0X"} else {"0x"};}
                                    if *kind=='X' {format!("{x:X}")} else {format!("{x:x}")}
                                }
                                'o'=>format!("{x:o}"),
                                _=>x.to_string(),
                            };
                            if precision==Some(0) && x==0 {digits.clear();}
                            if let Some(p)=precision {digits=format!("{digits:0>p$}");}
                            if *kind=='o' && flags.contains('#') && !digits.starts_with('0') {prefix="0";}
                            digits.into_bytes()
                        }
                    };
                    let pad=width.saturating_sub(prefix.len()+body.len());
                    let zero=flags.contains('0') && !left && can_pad_zero;
                    if !left && !zero {out.resize(out.len()+pad,b' ');}
                    out.extend_from_slice(prefix.as_bytes());
                    if zero {out.resize(out.len()+pad,b'0');}
                    out.append(&mut body);
                    if left {out.resize(out.len()+pad,b' ');}
                }
            }
            if out.len()>65536 {return Err(invalid(0,"output exceeds 64 KiB"));}
        }
        let ret=if self.putchar {values[0]&255} else {out.len() as u64};
        Ok((out,ret))
    }
}
fn sign(negative:bool,flags:&str)->&'static str {
    if negative {"-"} else if flags.contains('+') {"+"} else if flags.contains(' ') {" "} else {""}
}

fn float(x:f64,kind:char,precision:usize,alternate:bool)->String {
    let mode=kind.to_ascii_lowercase();
    let mut suffix=String::new();
    let mut body=if !x.is_finite() {
        x.to_string().to_ascii_lowercase()
    } else if mode=='f' {
        format!("{x:.precision$}")
    } else {
        // %g picks its notation using the exponent *after* rounding.
        let decimals=if mode=='g'{precision.saturating_sub(1)}else{precision};
        let scientific=format!("{x:.decimals$e}");
        let (digits,power)=scientific.split_once('e').expect("finite scientific notation");
        let exp=power.parse::<i32>().expect("floating exponent");
        if mode=='g' && (-4..=decimals as i32).contains(&exp) {
            let places=(decimals as i32-exp) as usize;
            format!("{x:.places$}")
        }else{
            suffix=format!("e{exp:+03}");
            digits.to_owned()
        }
    };
    if x.is_finite() && alternate && !body.contains('.') {body.push('.');}
    if mode=='g' && !alternate && body.contains('.') {
        body.truncate(body.trim_end_matches('0').trim_end_matches('.').len());
    }
    body.push_str(&suffix);
    if kind.is_ascii_uppercase(){body.make_ascii_uppercase();}
    body
}
