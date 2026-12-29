//! Compile print operands to ordinary, bounds-checked C loads and output.
//! Keep one base per aggregate. Never follow pointers while expanding fields.
use super::*;
use crate::output::Output;

struct Display {
    format:char,
    text:String,
    values:Vec<Value>,
    remaining:usize,
}

impl Lower<'_, '_> {
    fn examine_address(&mut self,n:&Node,pos:u32)->Result<Value> {
        if n.ty.kind==Kind::Array {return self.address(n.child(),pos)}
        if !n.ty.ptr() && !n.ty.integer() {
            return Err(Error::new("C_GDB",pos,"Use x with a pointer, array or address."))
        }
        self.expr(n.child())
    }

    pub(super) fn examine(&mut self,id:Id,count:u32,width:u8,format:char,pos:u32)->Result<()> {
        let unit=self.frame.unit.clone();
        let base=self.examine_address(&unit.tree[id],pos)?;
        let mut args=Vec::with_capacity(2*count as usize);
        let access=Access{offset:0,bytes:width,shift:0,bits:width*8,signed:format=='d',volatile:true,repeated:false};
        for i in 0..count {
            let address=if i==0 {base}else{
                let index=self.imm(i.into());
                self.effect(Action::Offset{stride:width.into(),negative:false,signed:false},pos,&[base,index])?
            };
            args.push(address);
            args.push(self.effect(Action::Load(access),pos,&[address])?);
        }
        let prefix=match format{'x'=>"0x",'o'=>"0o",_=>""};
        let fmt=format!("0x%lx: {prefix}%l{format}\n").repeat(count as usize);
        let output=Output::inspection(&fmt,args.len())?;
        self.effect(Action::Print(output),pos,&args)?;
        Ok(())
    }

    pub(super) fn print_value(&mut self,id:Id,format:char,pos:u32)->Result<()> {
        let unit=self.frame.unit.clone();
        let n=&unit.tree[id];
        let mut display=Display{format,text:String::new(),values:vec![],remaining:64};
        if format=='s' {
            let limit=if n.ty.kind==Kind::Array && n.ty.size!=0 {n.ty.size.min(256)}else{256};
            display.text=format!("\"%.{limit}s\"");
            display.values.push(self.examine_address(n,pos)?);
        } else if n.ty.aggregate() {
            let Place::Memory(base)=self.place(n.child())? else{return Err(Error::internal("missing aggregate storage"))};
            self.display_fields(&mut display,base,n.ty,&n.kids[1..],pos)?;
        } else {
            let value=self.expr(n.child())?;
            self.display_scalar(&mut display,value,n.ty,pos)?;
        }
        display.text.push('\n');
        let output=Output::inspection(&display.text,display.values.len())?;
        self.effect(Action::Print(output),pos,&display.values)?;
        Ok(())
    }

    fn display_fields(&mut self,d:&mut Display,base:Address,ty:Ty,fields:&[Id],pos:u32)->Result<()> {
        let unit=self.frame.unit.clone();
        let array=ty.kind==Kind::Array;
        let count=if array {
            if ty.size==0 || ty.stride==0 || fields.len()!=1 {
                return Err(Error::new("C_GDB",pos,"Print one array element or declare the array bound."))
            }
            (ty.size/ty.stride) as usize
        }else{fields.len()};
        d.text.push('{');
        for i in 0..count {
            if i!=0 {d.text.push_str(", ")}
            if d.remaining==0 {d.text.push_str("...");break}
            d.remaining-=1;
            let field=&unit.tree[fields[if array{0}else{i}]];
            let mut addr=self.member(base,field)?;
            if array {
                addr.offset=addr.offset.checked_add(i as u32*ty.stride).ok_or_else(||Error::limit("large array offset"))?;
            }else{
                d.text.push_str(&field.name().replace('%',"%%"));
                d.text.push_str(" = ");
            }
            if field.ty.atomic(){return Err(Error::unsupported(pos,"_Atomic access"))}
            if field.ty.aggregate() {
                self.display_fields(d,addr,field.ty,&field.kids,pos)?;
            }else{
                let value=self.load(Place::Memory(addr),field.ty,pos)?;
                self.display_scalar(d,value,field.ty,pos)?;
            }
        }
        d.text.push('}');
        Ok(())
    }

    fn display_scalar(&mut self,d:&mut Display,mut value:Value,ty:Ty,pos:u32)->Result<()> {
        Abi::scalar(ty,pos)?;
        if ty.float() && d.format==' ' {
            if ty.size==4 {
                let mut double=ty;
                double.size=8;
                value=self.effect(Action::Cast(ty,double),pos,&[value])?;
            }
            d.text.push_str(if ty.size==4{"%.9g"}else{"%.17g"});
        }else{
            let format=match d.format {
                ' ' if ty.ptr()=>'x',
                ' ' if ty.signed()=>'d',
                ' '=>'u',
                other=>other,
            };
            if format=='x'{d.text.push_str("0x")}
            if format=='o'{d.text.push('0')}
            d.text.push('%');
            d.text.push_str(match ty.size {
                1=>"hh",2=>"h",4=>"",8=>"l",
                _=>return Err(Error::new("C_GDB",pos,"Print a scalar of 1, 2, 4 or 8 bytes.")),
            });
            d.text.push(format);
        }
        d.values.push(value);
        Ok(())
    }
}
