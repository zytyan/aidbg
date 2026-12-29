//! Private, synchronous ABI shared with aro/translate.zig and aro/inject.zig.
//! Zig owns all borrowed buffers until each callback returns. Rust never
//! gives the frontend a target handle or a pointer to application storage.
use super::{Arch,Error,Result,SOURCE_LIMIT};
use std::{panic::{catch_unwind,AssertUnwindSafe}, slice, str};

pub use aidbg_expr::c_types::{Field,Qualifiers,Scalar,Shape,TypeName};

/// All handles are scoped to one snapshot. A miss is distinct from an
/// ambiguous name, unusable layout, or a cancelled lookup.
pub trait Types {
    /// A type handle for Aro and a stable key for the checked frame plan.
    fn frame_local(&mut self,name:&str,_site:Option<&str>,_siblings:&[&str])->Result<(u32,u64)> {
        Err(Error::new("C_LOCAL_NAME",0,format!("No debug type for {name}. Use target_local inside the corresponding aidbg_breakpoint or pause block.")))
    }
    fn selected_local(&mut self,name:&str,function:Option<&str>,siblings:&[&str])->Result<(u32,u64)> {
        self.frame_local(name,function,siblings)
    }
    /// A missing frame name may be a global. Ambiguity is always an error.
    /// The optional key denotes a checked frame capture, not a target address.
    fn query_variable(&mut self,name:&str,site:Option<&str>,frame:bool,selected:bool)->Result<Option<(u32,Option<u64>)>> {
        if !frame {return Ok(None)}
        let (ty,key)=if selected{self.selected_local(name,site,&[])}else{self.frame_local(name,site,&[])}?;
        Ok(Some((ty,Some(key))))
    }
    fn lookup(&mut self,kind:TypeName,name:&str)->Result<Option<u32>>;
    /// File-scope DWARF enumerators may span the full i64 and u64 ranges.
    fn enumerator(&mut self,_name:&str)->Result<Option<i128>> {Ok(None)}
    fn shape(&mut self,ty:u32)->Result<(Shape,Qualifiers)>;
    fn field(&mut self,record:u32,member:&str)->Result<Option<Field>>;
    /// Direct declaration order for a C initializer or whole-record print.
    fn initializer_names(&mut self,_record:u32)->Result<Option<Vec<String>>> {Ok(None)}
    fn alignment(&mut self,record:u32)->Result<Option<u32>>;
    /// True only when *all* bytes can be prefetched, including the members
    /// a lazy frontend has not requested. Unknown records stay scalar.
    fn may_batch(&mut self,_record:u32)->bool {false}
}
impl Types for () {
    fn lookup(&mut self,_:TypeName,_:&str)->Result<Option<u32>> { Ok(None) }
    fn shape(&mut self,_:u32)->Result<(Shape,Qualifiers)> { Err(Error::internal("unknown type")) }
    fn field(&mut self,_:u32,_:&str)->Result<Option<Field>> { Ok(None) }
    fn alignment(&mut self,_:u32)->Result<Option<u32>> { Ok(None) }
}

#[derive(Debug,Clone,Copy,PartialEq,Eq,Default)]
pub(crate) enum Kind {
    #[default] Void, Bool, Signed, Unsigned, Float, Pointer, Array, Record, Function, Other,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq,Default)]
pub(crate) struct Ty {
    pub kind:Kind, pub size:u32, pub align:u32, pub stride:u32, flags:u32,
}
impl Ty {
    pub fn volatile(self)->bool { self.flags&1!=0 }
    pub fn constant(self)->bool { self.flags&2!=0 }
    pub fn atomic(self)->bool { self.flags&4!=0 }
    pub fn function_pointer(self)->bool { self.flags&8!=0 }
    pub fn byte_pointer(self)->bool { self.flags&16!=0 }
    pub fn void_pointer(self)->bool { self.flags&32!=0 }
    pub fn mixed(self)->bool { self.flags&64!=0 }
    pub fn pointee_volatile(self)->bool { self.flags&128!=0 }
    pub fn signed(self)->bool { self.kind==Kind::Signed }
    pub fn integer(self)->bool { matches!(self.kind,Kind::Bool|Kind::Signed|Kind::Unsigned) }
    pub fn ptr(self)->bool { self.kind==Kind::Pointer }
    pub fn float(self)->bool { self.kind==Kind::Float }
    pub fn aggregate(self)->bool { matches!(self.kind,Kind::Array|Kind::Record) }
}

pub(crate) type Id = usize;
#[derive(Debug,Default,Clone)]
pub(crate) struct Node {
    pub tag:Box<str>, pub text:Vec<u8>, pub detail:String,
    pub ty:Ty, pub pos:u32, pub key:u32, pub bits:u32, pub value:u64, pub kids:Vec<Id>,
}
impl Node {
    pub fn tag(&self)->&str { &self.tag }
    pub fn name(&self)->&str { str::from_utf8(&self.text).unwrap_or("") }
    pub fn child(&self)->Id { self.kids.first().copied().unwrap_or(0) }
}
#[derive(Debug)]
pub(crate) struct Tree {
    pub nodes:Vec<Node>, pub roots:Vec<Id>, pub timings:crate::Timings,
}
impl std::ops::Index<Id> for Tree {
    type Output=Node;
    fn index(&self,id:Id)->&Self::Output { &self.nodes[id] }
}

struct Parse<'a> {
    types:&'a mut dyn Types, tree:Tree, error:Option<Error>, reported:bool, bytes:usize,
}

#[repr(C)]
#[derive(Clone,Copy)]
struct Bytes { data:*const u8, len:usize }
impl From<&str> for Bytes {
    fn from(text:&str)->Self { Self{data:text.as_ptr(), len:text.len()} }
}
impl Bytes {
    // SAFETY: constructed only by the pinned Zig adapter. Empty slices may
    // have an undefined data pointer, which we must never dereference.
    unsafe fn view(&self)->&[u8] {
        if self.len==0 { &[] } else { unsafe { slice::from_raw_parts(self.data,self.len) } }
    }
}
#[repr(C)]
struct Wire {
    tag:Bytes,text:Bytes,detail:Bytes,
    kind:u32,size:u32,align:u32,stride:u32,flags:u32,
    pos:u32,key:u32,bits:u32,value:u64,
    children:*const u32,count:usize,
}
#[repr(C)]
#[derive(Default)]
struct Fact {
    id:u32,kind:u32,flags:u32,size:u32,align:u32,bits:u32,offset:u64,
}
unsafe extern "C" {
    fn aidbg_c_parse(ctx:*mut std::ffi::c_void,src:Bytes,prelude:Bytes,arm64:bool)->bool;
}

impl Parse<'_> {
    fn query(&mut self,op:u32,id:u32,name:&str)->Result<Option<Fact>> {
        self.tree.timings.queries+=1;
        if self.tree.timings.queries>16_384 {return Err(Error::limit("too many C type queries"));}
        let mut f=Fact::default();
        match op {
            0..=3 => {
                self.tree.timings.names+=1;
                let ns=[TypeName::Typedef,TypeName::Struct,TypeName::Union,TypeName::Cpp][op as usize];
                let Some(handle)=self.types.lookup(ns,name)? else {
                    if ns==TypeName::Cpp {
                        return Err(Error::new("C_TYPE",0,format!("no unique C++ type {name:?}, give the complete instantiated type name")));
                    }
                    return Ok(None);
                };
                f.id=handle;
            }
            4 => {
                let (shape,qual)=self.types.shape(id)?;
                f.flags=u32::from(qual.constant)|(u32::from(qual.volatile)<<1)|(u32::from(qual.atomic)<<2);
                f.kind=match shape {
                    Shape::Scalar(s)=>s as u32,
                    Shape::Record{union,size,align}=>{
                        f.size=size; f.align=align.unwrap_or(0);
                        if union {2} else {1}
                    }
                    Shape::Pointer(child)=>{f.id=child;3}
                    Shape::Array{element,count}=>{f.id=element;f.size=count;4}
                    Shape::Alias(child)=>{f.id=child;5}
                    Shape::Subroutine=>6,
                };
            }
            5 => {
                let Some(field)=self.types.field(id,name)? else {return Ok(None)};
                self.tree.timings.fields+=1;
                f.id=field.ty; f.offset=field.bit_offset; f.bits=field.bit_width.unwrap_or(0);
            }
            6 => {
                self.tree.timings.alignments+=1;
                f.align=self.types.alignment(id)?.ok_or_else(||Error::new("C_ALIGNMENT",0,
                    "unknown record alignment, provide an explicit C layout"))?;
            }
            7 => f.flags=u32::from(self.types.may_batch(id)),
            8|9|11..=13 => {
                let mut fields=name.split('\0');
                let site=fields.next().filter(|v| !v.is_empty());
                let name=fields.next().ok_or_else(||Error::internal("missing local name"))?;
                if op>=11 {
                    let Some((ty,key))=self.types.query_variable(name,site,op!=11,op==13)
                        .map_err(|mut e|{e.position=id;e})? else {return Ok(None)};
                    f.id=ty;
                    f.flags=u32::from(key.is_some());
                    f.offset=key.unwrap_or_default();
                    return Ok(Some(f))
                }
                let siblings=fields.collect::<Vec<_>>();
                let local=if op==9{self.types.selected_local(name,site,&siblings)}else{self.types.frame_local(name,site,&siblings)};
                (f.id,f.offset)=local.map_err(|mut e|{e.position=id;e})?;
            }
            10 => {
                self.tree.timings.names+=1;
                let Some(value)=self.types.enumerator(name).map_err(|mut e|{e.position=id;e})? else {
                    return Ok(None);
                };
                if !(i64::MIN as i128..=u64::MAX as i128).contains(&value) {
                    return Err(Error::unsupported(id,"enum constant exceeds 64 bits"));
                }
                f.offset=value as u64;
                f.flags=u32::from(value<0);
            }
            _=>return Err(Error::internal("unexpected Aro type query")),
        }
        Ok(Some(f))
    }

    // No unwinding through Zig. Retain the first specific failure for the
    // caller even when Aro later reports a generic parse error.
    fn guard(&mut self, fail:u32, work:impl FnOnce(&mut Self)->Result<u32>)->u32 {
        if self.error.is_some() {return fail;}
        match catch_unwind(AssertUnwindSafe(||work(self))) {
            Ok(Ok(v))=>v,
            Ok(Err(e))=>{self.error=Some(e);fail}
            Err(_)=>{self.error=Some(Error::internal("Aro bridge failed"));fail}
        }
    }
}

// Passing source ranges keeps the decoded C string owned by Aro. A frame
// change affects only subsequent commands in this one literal.
#[repr(C)]
struct QueryRange { start:u32,end:u32,formatted:u32,frame:u32 }

#[unsafe(no_mangle)]
unsafe extern "C" fn aidbg_gdb_operands(ctx:&mut Parse<'_>,pos:u32,data:*const u8,len:usize,out:&mut [QueryRange;16])->u32 {
    use crate::gdb::Command;
    ctx.guard(u32::MAX,|_|{
        let input=Bytes{data,len};
        let text=str::from_utf8(unsafe{input.view()})
            .map_err(|_|Error::new("C_GDB",pos,"Use a UTF-8 query literal."))?;
        let mut count=0;
        let mut frame=0;
        for op in crate::gdb::commands(text,pos)? {
            let (expr,formatted)=match op {
                Command::Control(_)=>continue,
                Command::Frame(index)=>{frame=index;continue}
                Command::Print{expr,..}|Command::Examine{expr,..}=>(expr,0),
                Command::Printf(args)=>(args,1),
            };
            let start=expr.as_ptr() as usize-text.as_ptr() as usize;
            out[count]=QueryRange{start:start as u32,end:(start+expr.len()) as u32,formatted,frame};
            count+=1;
        }
        Ok(count as u32)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn aidbg_type_query(ctx:&mut Parse<'_>, op:u32, id:u32, data:*const u8, len:usize, out:&mut Fact)->u32 {
    ctx.guard(2,|ctx| {
        let key=Bytes{data,len};
        let name=str::from_utf8(unsafe{key.view()}).map_err(|_|Error::internal("non UTF-8 type name"))?;
        let start=std::time::Instant::now();
        let fact=ctx.query(op,id,name)?;
        ctx.tree.timings.types+=start.elapsed();
        match fact {
            None=>Ok(0),
            Some(f)=>{*out=f; Ok(1)}
        }
    })
}
// Copy names into the parser arena. No references into the type provider
// survive the callback. Types and positions still go through the field query.
#[unsafe(no_mangle)]
unsafe extern "C" fn aidbg_initializer_names(ctx:&mut Parse<'_>,id:u32,ptr:*mut u8,capacity:usize)->u32 {
    ctx.guard(0,|ctx| {
        let invalid=||Error::unsupported(0,"This initializer needs a complete, ordered list of named fields. Declare the full struct in C first or assign the fields you need by name.");
        let start=std::time::Instant::now();
        let names=ctx.types.initializer_names(id)?.ok_or_else(invalid)?;
        ctx.tree.timings.types+=start.elapsed();
        ctx.tree.timings.queries+=1;
        if names.is_empty() || names.len()>8192 {return Err(invalid())}
        let mut used=0;
        for name in names {
            if name.is_empty() || name.contains('\0') || name.len()>=capacity-used {return Err(invalid())}
            // SAFETY: the Zig caller passes writable space for capacity bytes,
            // wholly within its arena and disjoint from these owned names.
            unsafe {
                std::ptr::copy_nonoverlapping(name.as_ptr(),ptr.add(used),name.len());
                used+=name.len();
                ptr.add(used).write(0);
            }
            used+=1;
        }
        Ok(used as u32)
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn aidbg_c_node(ctx:&mut Parse<'_>, w:&Wire)->u32 {
    ctx.guard(0,|ctx| {
        let id=ctx.tree.nodes.len();
        ctx.bytes=ctx.bytes.saturating_add(w.text.len+w.detail.len+4*w.count);
        if id>=65536 || ctx.bytes>4*1024*1024 {return Err(Error::limit("expanded C tree too large"));}
        let mut kids=vec![];
        if w.count>0 {
            for &n in unsafe {slice::from_raw_parts(w.children,w.count)} {
                if n as usize>=id {return Err(Error::internal("invalid tree edge"));}
                kids.push(n as usize);
            }
        }
        let tag=str::from_utf8(unsafe{w.tag.view()}).map_err(|_|Error::internal("invalid C node"))?;
        // Aro leaves the call and its implicit function-to-pointer conversion
        // without a token. Keep the source location of the function use.
        let pos=if w.pos==0 && matches!(tag,"call"|"target_call"|"function_address") {
            kids.first().map_or(0,|&child|ctx.tree[child].pos)
        } else {w.pos};
        if tag=="root" {ctx.tree.roots.push(id);}
        let kind=[Kind::Void,Kind::Bool,Kind::Signed,Kind::Unsigned,Kind::Float,
            Kind::Pointer,Kind::Array,Kind::Record,Kind::Function,Kind::Other]
            .get(w.kind as usize).copied().ok_or_else(||Error::internal("invalid C type"))?;
        ctx.tree.nodes.push(Node{
            tag:tag.into(),text:unsafe{w.text.view()}.to_vec(),detail:String::from_utf8_lossy(unsafe{w.detail.view()}).into_owned(),
            ty:Ty{kind,size:w.size,align:w.align,stride:w.stride,flags:w.flags},
            pos,key:w.key,bits:w.bits,value:w.value,kids,
        });
        Ok(id as u32)
    })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn aidbg_c_error(ctx:&mut Parse<'_>,pos:u32,msg:Bytes) {
    // Aro can report diagnostics, then unwind through a generic error.
    // Byte zero is a valid source location for the first diagnostic.
    if std::mem::replace(&mut ctx.reported,true) {return}
    if let Some(e)=&mut ctx.error {
        if e.position==0 {e.position=pos;}
        return;
    }
    let msg=String::from_utf8_lossy(unsafe{msg.view()});
    let (code,detail)=if let Some(m)=msg.strip_prefix("C_MAIN_SIGNATURE: ") {("C_MAIN_SIGNATURE",m)}
        else if let Some(m)=msg.strip_prefix("C_GDB: ") {("C_GDB",m)}
        else if let Some(m)=msg.strip_prefix("C_LOCAL_DECL: ") {("C_LOCAL_DECL",m)}
        else if let Some(m)=msg.strip_prefix("C_CONTROL: ") {("C_CONTROL",m)}
        else if let Some(m)=msg.strip_prefix("C_TARGET_CALL: ") {("C_TARGET_CALL",m)}
        else if let Some(m)=msg.strip_prefix("C_UNSUPPORTED: ") {("C_UNSUPPORTED",m)}
        else if msg=="InvalidQualifiedType" {("C_TYPE","Use an existing qualified type such as demo::Node or std::vector<int> in a C declaration or cast.")}
        else if msg=="InvalidExtension" {("C_LOCATION_INVALID","Declare one object per extern. Use extern unsigned item@libapp.so+0x1234; or extern \"C++\" std::vector<int> items;")}
        else {("C_CHECK",msg.trim())};
    ctx.error=Some(Error::new(code,pos,detail));
}

pub(crate) fn parse(src:&str,prelude:&str,arch:Arch,types:&mut dyn Types)->Result<Tree> {
    if src.len()>SOURCE_LIMIT || prelude.len()>4*SOURCE_LIMIT {return Err(Error::limit("C unit or declaration environment too large"));}
    if src.contains('\0') {return Err(Error::new("C_CHECK",0,"NUL in C source"));}
    let mut p=Parse{types,tree:Tree{nodes:vec![Node::default()],roots:vec![],timings:Default::default()},error:None,reported:false,bytes:0};
    // The frontend uses a per-thread, per-invocation arena. No callbacks
    // outlive this call. The two string buffers are borrowed read-only.
    let ok=unsafe {aidbg_c_parse(std::ptr::from_mut(&mut p).cast(),src.into(),prelude.into(),arch==Arch::Aarch64)};
    if let Some(e)=p.error {return Err(e);}
    if !ok {return Err(Error::limit("cannot allocate C frontend scratch space"));}
    Ok(p.tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn self_contained_program_never_asks_for_target_types() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            for src in [
                "int main(void){return 0;}",
                "#include <stdio.h>\nint main(){printf(\"ok\"); return fflush(stdout);}",
                "typedef struct { unsigned id; } Row; int main(){return sizeof(((Row*)0)->id);}",
            ] {
                let tree=parse(src,"",arch,&mut ()).unwrap();
                assert_eq!(tree.timings.queries,0,"{arch:?} {src}");
            }
        }
    }
    #[test]
    fn abi_and_diagnostics() {
        for arch in [Arch::X86_64,Arch::Aarch64] {
            let src="#include <aidbg.h>\n#include <stdio.h>\ntypedef struct {unsigned a,b;} Pair;
                extern int fill(Pair *, unsigned); int main(void){ Pair p={1,2};
                 unsigned n=3u; for(int i=0;i<3;i++)n+=i;
                 int r=fill(&p,n); if (r!=0) return r; printf(\"%u\\n\",p.a); }";
            let tree=parse(src,"",arch,&mut ()).unwrap();
            if std::env::var_os("AIDBG_DUMP_TREE").is_some() {
                for (i,n) in tree.nodes.iter().enumerate() {eprintln!("{i} {n:?}");}
            }
            assert_eq!(tree.roots.len(),3);
            assert!(tree.nodes.iter().any(|n|n.tag()=="call"));
            assert!(parse("#include </etc/passwd>\n", "",arch,&mut ()).is_err());
            let err=parse("int main(void) {\n return missing;\n}", "",arch,&mut ()).unwrap_err();
            assert!(err.message.contains("missing"),"{err}");
            assert!(err.diagnostic("int main(void) {\n return missing;\n}").contains("eval.c:2:"),"{err}");
        }
    }
}
