use aidbg_c::*;
use std::{sync::Arc,time::Duration};
#[path="execute/library.rs"]
mod library;

const REMOTE:u64=0x1234_5678_2000;
const STACK:u64=0x7654_3210_1000;
const PAGE:usize=4096;
struct Host {
    epoch:u64,
    bytes:Vec<u8>, shared:Vec<u8>, out:Vec<u8>, err:Vec<u8>, reads:Vec<(usize,usize)>, short:bool,
}
impl Default for Host {
    fn default()->Self {
        let mut bytes=vec![0;343*16];
        for i in 0..343 {
            bytes[16*i+1]=((if i<2 {i+4}else{i%3}) as u8)<<3;
            let id=match i {0=>37,1=>42,_=>i as u32};
            bytes[16*i+4..16*i+8].copy_from_slice(&id.to_le_bytes());
        }
        Self{epoch:0,bytes,shared:vec![0;3*PAGE],out:vec![],err:vec![],reads:vec![],short:false}
    }
}
impl Memory for Host {
    fn epoch(&self)->u64 { self.epoch }
    fn read(&mut self,a:u64,n:usize)->Result<Vec<u8>> {
        let off=a.checked_sub(REMOTE).ok_or_else(||Error::new("C_READ",0,"unmapped"))? as usize;
        self.reads.push((off,n));
        Ok(self.bytes.get(off..off+n).ok_or_else(||Error::new("C_READ",0,"past end"))?.to_vec())
    }
    fn window(&mut self,a:u64,n:usize)->Result<Option<Vec<u8>>> {
        if self.short {return Ok(None);}
        // Mirror the available prefix of a sparse core segment.
        let left=self.bytes.len().saturating_sub(a.saturating_sub(REMOTE) as usize);
        self.read(a,n.min(left)).map(Some)
    }
    fn gather(&mut self,a:u64,stride:usize,width:usize,count:usize)->Result<Option<Vec<u8>>> {
        if self.short {return Ok(None);}
        let off=(a-REMOTE) as usize;
        self.reads.push((off,width*count));
        let mut packed=Vec::new();
        for i in 0..count{
            let start=off+i*stride;
            packed.extend_from_slice(&self.bytes[start..start+width]);
        }
        Ok(Some(packed))
    }
    fn read_shared(&mut self,a:u64,out:&mut [u8])->Result<()> {
        let i=(a-STACK) as usize;
        out.copy_from_slice(&self.shared[i..i+out.len()]);
        Ok(())
    }
    fn write_shared(&mut self,a:u64,src:&[u8])->Result<()> {
        let i=(a-STACK) as usize;
        self.shared[i..i+src.len()].copy_from_slice(src);
        Ok(())
    }
    fn output(&mut self,stream:Stream,b:&[u8])->Result<()> {
        match stream {Stream::Out=>&mut self.out,Stream::Err=>&mut self.err}.extend_from_slice(b);
        Ok(())
    }
}

fn compile(s:&str,defs:&Definitions)->Result<Arc<Program>> {
    Compiler::new(Arch::X86_64,PAGE).compile(s,&mut (),defs).map(Arc::new)
}
fn bind(host:&mut Host,p:Arc<Program>,defs:&mut Definitions)->Result<Execution> {
    let mut next=defs.extend(&p,PAGE)?;
    let imports=p.imports.iter().map(|i|(!next.script_object(i).unwrap()).then_some(External{address:REMOTE,batch:true,volatile:false})).collect();
    let shared=(next.storage(&p)?==Storage::Shared).then_some(Shared{
        start:STACK-4096,end:STACK+16384,stack:STACK,statics:STACK+8192,capacity:PAGE,
    });
    let vm=Execution::start(p,&mut next,&Bindings{shared,imports},host)?;
    *defs=next;
    Ok(vm)
}
fn finish(vm:&mut Execution,h:&mut Host)->Result<i32> {
    loop {
        match vm.advance(h,Duration::from_secs(1))? {
            Step::Yield=>continue,
            Step::Done(x)=>return Ok(x),
            Step::Control{..}=>panic!("unexpected debugger operation"),
            Step::Call{..}=>panic!("unexpected native call"),
        }
    }
}
fn run(h:&mut Host,src:&str)->Result<i32> {
    let mut defs=Definitions::default();
    let p=compile(src,&defs)?;
    let mut vm=bind(h,p,&mut defs)?;
    finish(&mut vm,h)
}

#[test]
fn extern_array_base_stride_and_limits() {
    let mut h=Host::default();
    // A data array decays to its own address. A pointer variable still
    // requires a load of the pointer stored at that same test address.
    h.bytes[..8].copy_from_slice(&(REMOTE+64).to_le_bytes());
    h.bytes[9]=21;
    h.bytes[64+9]=99;
    assert_eq!(run(&mut h,"extern unsigned char a[]; int main(void){return a[9];}").unwrap(),21);
    assert_eq!(h.reads,[(9,1)]);
    assert_eq!(run(&mut h,"extern unsigned char *p; int main(void){return p[9];}").unwrap(),99);
    assert_eq!(run(&mut h,r#"extern unsigned char rows[][8];
        int main(void){ unsigned char (*p)[8]=rows; return p[1][1]+sizeof rows[0]; }"#).unwrap(),29);
    assert_eq!(run(&mut h,r#"int main(void){
        extern const volatile unsigned char a[]@fixture+0x140;
        const volatile unsigned char *p=a+9;
        return *p + 9[a];
    }"#).unwrap(),42);
    assert!(h.reads.ends_with(&[(9,1),(9,1)]));
    let defs=Definitions::default();
    assert!(compile("extern int a[]; int main(void){return sizeof a;}",&defs).is_err());
    let src="extern unsigned char a[]; int main(void){return a[9];}";
    let mut p=Compiler::new(Arch::X86_64,PAGE).compile(src,&mut (),&defs).unwrap();
    assert!(p.imports[0].incomplete_array());
    p.imports[0].size=9;
    let mut vm=bind(&mut h,Arc::new(p),&mut Definitions::default()).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap_err().code,"C_BOUNDS");
    let mut defs=defs.extend(&compile("int nums[2]={17,25};",&defs).unwrap(),PAGE).unwrap();
    for (i,expect) in [(1,Ok(25)),(2,Err("C_BOUNDS"))] {
        let p=compile(&format!("extern int nums[]; int main(void){{return nums[{i}];}}"),&defs).unwrap();
        assert!(defs.script_object(&p.imports[0]).unwrap());
        let result=bind(&mut h,p,&mut defs).and_then(|mut vm|finish(&mut vm,&mut h));
        assert_eq!(result.map_err(|e|e.code),expect);
    }
    let p=compile("extern short nums[]; int main(void){return nums[0];}",&defs).unwrap();
    assert_eq!(defs.script_object(&p.imports[0]).unwrap_err().code,"C_DECLARATION");
}

#[test]
fn dwarf_enumerator_expressions_and_shadowing() {
    struct Enums;
    impl Types for Enums {
        fn lookup(&mut self,_:TypeName,_:&str)->Result<Option<u32>> {Ok(None)}
        fn shape(&mut self,_:u32)->Result<(Shape,Qualifiers)> {unreachable!()}
        fn field(&mut self,_:u32,_:&str)->Result<Option<Field>> {unreachable!()}
        fn alignment(&mut self,_:u32)->Result<Option<u32>> {unreachable!()}
        fn enumerator(&mut self,name:&str)->Result<Option<i128>> {
            Ok(match name {
                "conn_closed"=>Some(10), "ascii_prot"=>Some(3), "BAD"=>Some(-5),
                "HIGH_BIT"=>Some(1<<63), "LOWEST"=>Some(i64::MIN as i128),
                "collision"=>return Err(Error::new("C_TYPE_AMBIGUOUS",0,"ambiguous enum")),
                _=>None,
            })
        }
    }
    for arch in [Arch::X86_64,Arch::Aarch64] {
        let mut cc=Compiler::new(arch,PAGE);
        let mut defs=Definitions::default();
        let src=r#"
            #define tag ascii_prot
            enum { local_count = tag + 1 };
            _Static_assert(LOWEST < -1 && HIGH_BIT > 0 && (HIGH_BIT >> 63) == 1, "width");
            int main(void) {
                int a[local_count]={0,0,0,conn_closed};
                int n=BAD;
                { int collision=2; int conn_closed=1; n+=collision+conn_closed; }
                switch (a[tag]) {
                    case conn_closed: return n + conn_closed + ascii_prot;
                    default: return 0;
                }
            }"#;
        let program=cc.compile(src,&mut Enums,&defs).unwrap();
        assert!(program.imports.is_empty() && !program.requires_thread());
        let mut h=Host::default();
        let mut vm=bind(&mut h,Arc::new(program),&mut defs).unwrap();
        assert_eq!(finish(&mut vm,&mut h).unwrap(),11);
        assert!(h.reads.is_empty());
        let src="int main(void){return collision;}";
        let err=cc.compile(src,&mut Enums,&defs).err().unwrap();
        assert_eq!((err.code,err.position),("C_TYPE_AMBIGUOUS",src.find("collision").unwrap() as u32));
        assert!(cc.compile("int main(void){return not_an_enum;}",&mut Enums,&defs).is_err());
    }
}

#[test]
fn ordinary_and_volatile() {
    for qualifier in ["","volatile "] {
        let mut h=Host::default();
        let src=format!(r#"
          typedef struct Port {{ unsigned char kind; unsigned flags:3; unsigned ready:5; unsigned id; struct Port *next; }} Port;
          extern {qualifier}Port items[343];
          int main(void) {{
            unsigned sum=0;
            for (unsigned i=0;i<sizeof items/sizeof *items;i++) if(items[i].ready) sum+=items[i].id;
            printf("sum=%u\n",sum); return sum;
          }}
        "#);
        assert_eq!(run(&mut h,&src).unwrap(),39066);
        assert_eq!(h.out,b"sum=39066\n");
        // Updating a private local must not invalidate the target read
        // window or coalesce accesses explicitly marked volatile.
        let local=src.replace("unsigned sum=0;", "unsigned totals[2]={0};")
            .replace("sum+=", "totals[i%2]+=")
            .replace("printf(", "unsigned sum=totals[0]+totals[1]; printf(");
        let mut temp=Host::default();
        assert_eq!(run(&mut temp,&local).unwrap(),39066);
        assert_eq!(temp.reads,h.reads);
        assert!(temp.shared.iter().all(|b|*b==0));
        if qualifier.is_empty() {
            assert_eq!(h.reads,[(0,5488)]);
            h.short=true;
            h.reads.clear();
            assert_eq!(run(&mut h,&src).unwrap(),39066);
            assert_eq!(h.reads.len(),572);
        } else {
            assert_eq!(h.reads.len(),572);
            assert_eq!(h.reads.iter().map(|(_,n)|n).sum::<usize>(),1259);
        }
    }
}

#[test]
fn semantics() {
    let mut h=Host::default();
    for (src,expect) in [
        ("int main(){ }",0),
        ("int main(){int x=-3; unsigned y=2;return x<y;}",0),
        ("int main(){ int a=3,b=0; while(a-->0){if(a==1)continue; b+=a;} return b;}",2),
        ("int main(void){int i=0;do i++;while(i<4);return i==4 && i!=0 ? i : 0;}",4),
        ("int main(){int a=1,b=2;for(int i=0;i<3;++i){int t=a; a=b;b=t;}return 10*a+b;}",21),
        ("int main(){ int x=5; {int x=10;x++;} return x;}",5),
        ("int add(int a,int b){return a+b;} int twice(int a){return add(a,a);} int main(){return twice(21);}",42),
        ("int main(void){int a=3; int *p=&a; (*p)++;return a;}",4),
        ("int main(void){int n=2;int a[3]={1,n,3};return a[1]+a[2];}",5),
        ("int main(void){int n=3;struct A{int x,y;} a={n,5}; return a.x+a.y;}",8),
        ("int main(){unsigned long a=0xFFFFFFFF00000007UL;return (unsigned)a;}",7),
        ("int main(){int a=-10; return (signed char)(a-250);}",-4),
        ("int main(){ double x=2.75; return (int)(x*4.0); }",11),
        ("int main(){int i=2; switch(i){case 1:return 3;case 2:i+=3; break;default:i=7;}return i;}",5),
        ("int main(){int a=0;return a && *(int*)0;}",0),
        ("int main(){return 1 || *(int*)0;}",1),
        ("int main(){int a=123; return sizeof a;}",4),
        ("int main(){int a=1;return ++a*16;}",32),
    ] {
        let actual=run(&mut h,src).unwrap_or_else(|e|panic!("{src} {e}"));
        assert_eq!(actual,expect,"{src}");
    }
    assert!(h.reads.is_empty());
}

#[test]
fn outputs_and_no_target_stdio() {
    let mut h=Host::default();
    let src=r#"#include <stdio.h>
        int main(void){
            int n=3;
            int len=printf("%zu %lld %08x %p %.3s %.2f %d%%\n",sizeof n,-123LL,0x2Au,(void*)0x123456,"abcdef",2.5,n++);
            fputs("成功",stdout); putchar('!'); fprintf(stderr,"err=%d",n); puts("done");
            return len;
        }"#;
    let expected="4 -123 0000002a 0x123456 abc 2.50 3%\n";
    assert_eq!(run(&mut h,src).unwrap() as usize,expected.len());
    assert_eq!(h.out,format!("{expected}成功!done\n").as_bytes());
    assert_eq!(h.err,b"err=4");
    assert!(h.reads.is_empty());
    for fmt in ["%n","%9999d","%s","%u %u","%f"] {
        assert!(compile(&format!("int main(){{printf(\"{fmt}\",1);}}"),&Definitions::default()).is_err(),"{fmt}");
    }
}

#[test]
fn resume_rechecks_values_and_preserves_frame() {
    let src=r#"#include <aidbg.h>
        extern int start(unsigned *); extern unsigned wait_result(void);
        int main(void){
            unsigned x=37;
            if(!start(&x)) return 1;
            if(!wait_result())return 2;
            return x + 37;
        }"#;
    let mut h=Host::default();
    let mut defs=Definitions::default();
    let p=compile(src,&defs).unwrap();
    assert_eq!(p.stack_bytes,4);
    let mut vm=bind(&mut h,p,&mut defs).unwrap();
    let Step::Call{values,index:0}=vm.advance(&mut h,Duration::from_secs(1)).unwrap() else{panic!()};
    assert_eq!(values,[STACK]);
    assert_eq!(&h.shared[..4],37u32.to_le_bytes());
    vm.resume(1).unwrap();
    assert!(matches!(vm.advance(&mut h,Duration::from_secs(1)).unwrap(),Step::Call{index:1,..}));
    h.shared[..4].copy_from_slice(&45u32.to_le_bytes());
    vm.resume(1).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),82);
    assert!(vm.resume(1).is_err());
}

#[test]
fn private_storage_is_per_execution_even_with_a_full_shared_page() {
    let mut h=Host::default();
    let d=Definitions::default();
    let full=compile("char pad[4096];",&d).unwrap();
    let mut d=d.extend(&full,PAGE).unwrap();
    let p=compile(r#"
        #include <string.h>
        struct Counts { unsigned n:3; unsigned other:5; };
        int main(void){
            Counts a[2]={{1,7}};
            Counts *ptrs[2]={a,a+1};
            const char *msg=ptrs[0]->n ? "yes" : "no";
            memcpy(a+1,a,sizeof(*a));
            ptrs[1]->n+=2;
            printf("%s",msg);
            return a[0].n+ptrs[1]->n+ptrs[1]->other;
        }
    "#,&d).unwrap();
    assert!(!p.requires_thread() && p.shareable());
    assert_eq!(d.storage(&p).unwrap(),Storage::Private);
    assert!(d.same(&d.extend(&p,PAGE).unwrap()));
    let bindings=Bindings{shared:Some(Shared{
        start:STACK-4096,end:STACK+16384,stack:STACK,statics:STACK+8192,capacity:PAGE,
    }),imports:vec![]};
    h.shared.fill(0x5a);
    let mut first=Execution::start(p.clone(),&mut d,&bindings,&mut h).unwrap();
    let mut second=Execution::start(p,&mut d,&Bindings::default(),&mut h).unwrap();
    for vm in [&mut first,&mut second] {
        assert_eq!(finish(vm,&mut h).unwrap(),11);
        assert_eq!((vm.stats.shared_read,vm.stats.shared_written,vm.stats.remote_reads),(0,0,0));
    }
    assert_eq!(h.out,b"yesyes");
    let raw=compile(&format!("int main(){{char x[8]; return *(char*){STACK}ULL;}}"),&d).unwrap();
    let mut vm=Execution::start(raw,&mut d,&bindings,&mut h).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap_err().code,"C_BOUNDS");
    assert_eq!(run(&mut h,r#"int main(){char *p="no"; *p='x'; return 0;}"#).unwrap_err().code,"C_WRITE_DENIED");
    assert!(h.shared.iter().all(|&b|b==0x5a) && h.reads.is_empty());
}

#[test]
fn a_caller_and_a_shared_address_are_separate_requirements() {
    let mut d=Definitions::default();
    for (src,storage,thread) in [
        ("extern unsigned v; int main(){return v;}",Storage::None,false),
        ("extern int f(void); int main(){return f();}",Storage::None,true),
        ("int main(){int x=4;int *p=&x;return ++*p;}",Storage::Private,false),
        ("int main(){static int n=2;return ++n;}",Storage::Shared,false),
        ("extern int f(int *); int main(){int x=0;return f(&x);}",Storage::Shared,true),
    ] {
        let p=compile(src,&d).unwrap();
        assert_eq!(d.storage(&p).unwrap(),storage,"{src}");
        assert_eq!(p.requires_thread(),thread,"{src}");
    }
    let decl=compile("const char *saved; int count(void){static int n;return ++n;}",&d).unwrap();
    d=d.extend(&decl,PAGE).unwrap();
    let write=compile(r#"extern const char *saved;int main(){saved="kept";return count();}"#,&d).unwrap();
    assert_eq!(d.storage(&write).unwrap(),Storage::Shared);
    let mut h=Host::default();
    let mut vm=bind(&mut h,write,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),1);
    let read=compile("extern const char *saved;int main(){puts(saved);return saved[1];}",&d).unwrap();
    let mut vm=bind(&mut h,read,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),b'e' as i32);
    assert_eq!(h.out,b"kept\n");
    for (body,err) in [("return saved[5];","C_BOUNDS"),("((char *)saved)[0]='x';","C_WRITE_DENIED")] {
        let p=compile(&format!("extern const char *saved;int main(){{{body}}}"),&d).unwrap();
        let mut vm=bind(&mut h,p,&mut d).unwrap();
        assert_eq!(finish(&mut vm,&mut h).unwrap_err().code,err);
    }
    let call=compile("extern const char *saved; extern int consume(const char *);int main(){return consume(saved);}",&d).unwrap();
    let mut vm=bind(&mut h,call,&mut d).unwrap();
    let Step::Call{values,..}=vm.advance(&mut h,Duration::from_secs(1)).unwrap() else{panic!()};
    let offset=(values[0]-STACK) as usize;
    assert_eq!(&h.shared[offset..offset+5],b"kept\0");
    vm.resume(0).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),0);
    d.clear();
    let stale=compile(&format!("int main(){{static int x;return x+*(char*){}ULL;}}",values[0]),&d).unwrap();
    let mut vm=bind(&mut h,stale,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap_err().code,"C_BOUNDS");
    assert!(h.reads.is_empty());
}

#[test]
fn lifetime_and_capacity() {
    let mut h=Host::default();
    let mut d=Definitions::default();
    let decl=compile("unsigned samples=10;",&d).unwrap();
    assert!(!decl.has_main());
    d=d.extend(&decl,PAGE).unwrap();
    assert_eq!(d.count(),1);
    assert_eq!(d.bytes(),4);
    let p=compile("extern unsigned samples; int main(void){return ++samples;}",&d).unwrap();
    for result in [11,12] {
        let mut vm=bind(&mut h,p.clone(),&mut d).unwrap();
        assert_eq!(finish(&mut vm,&mut h).unwrap(),result);
    }
    let dup=compile("int other; unsigned samples=99;",&d).unwrap();
    assert_eq!(d.extend(&dup,PAGE).unwrap_err().code,"C_GLOBAL_EXISTS");
    assert_eq!(d.count(),1);
    let p=compile("int main(void){static unsigned v=20;return ++v;}",&d).unwrap();
    for result in [21,22] {
        let mut vm=bind(&mut h,p.clone(),&mut d).unwrap();
        assert_eq!(finish(&mut vm,&mut h).unwrap(),result);
    }
    d.clear();
    assert_eq!(d.count(),0);
    for (src,used) in [
        ("int main(void){int a[1024];return sizeof a;}",4096),
        ("int main(void){{char a[3072];}{char b[3072];}}",3072),
    ] {assert_eq!(compile(src,&d).unwrap().stack_bytes,used);}
    for src in [
        "int main(){unsigned a[1025];}",
        "int main(){{char a[3072];{char b[3072];}}}",
        "int main(){char a[4092];long b;return (int)&b;}",
    ] {assert_eq!(compile(src,&d).unwrap_err().code,"C_STACK_OVERFLOW");}
    for src in [
        "int main(){int a[2]={1,2};int b[2];return a[2];}",
        "int main(){int a[2]={1,2};return a[-1];}",
        "int main(){int *p; {int v=3;p=&v;} {int x=6;int *q=&x;return *p+*q;}}",
    ] {assert_eq!(run(&mut h,src).unwrap_err().code,"C_BOUNDS","{src}");}
}

#[test]
fn helper_and_type_exports() {
    let mut h=Host::default();
    let mut d=Definitions::default();
    let p=compile("typedef unsigned Count; int add(int a,int b){return a+b;}",&d).unwrap();
    d=d.extend(&p,PAGE).unwrap();
    let p=compile("int main(){ Count x=40; return add(x,2); }",&d).unwrap();
    let mut vm=bind(&mut h,p,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),42);
}

#[test]
fn declarations_are_idempotent_but_not_replaceable() {
    let mut d=Definitions::default();
    let src= "#include <stdint.h>\n typedef struct {uint32_t a,b;} Pair; extern int check(Pair *);";
    let p=compile(src,&d).unwrap();
    d=d.extend(&p,PAGE).unwrap();
    let p=compile("typedef struct{ uint32_t a, b; } Pair; extern int check(Pair*); int main(){return sizeof(Pair);}",&d).unwrap();
    let mut host=Host::default();
    let before=d.clone();
    let mut vm=bind(&mut host,p,&mut d).unwrap();
    assert!(before.same(&d));
    assert_eq!(finish(&mut vm,&mut host).unwrap(),8);
    assert!(compile("typedef struct{uint32_t a; double b;} Pair;",&d).is_err());
    assert!(compile("extern int check(double*);",&d).is_err());
    assert!(compile("int main(){char v;return check(&v);}",&d).is_err());
    assert!(compile("int main(){long v=5;return check(v);}",&d).is_err());
    assert!(compile("int main(){const Pair v={0};return check(&v);}",&d).is_err());
    let c=compile(r#"extern "C" int check(Pair*); int main(){Pair v={0};return check(&v);}"#,&d).unwrap();
    assert_eq!(c.functions[0].params,[Abi::Pointer(8)]);
    let p=compile("int variadic(const char *, ...);",&d).unwrap();
    d=d.extend(&p,PAGE).unwrap();
    assert_eq!(compile(r#"int main(){return variadic("n",1);}"#,&d).unwrap_err().code,"C_UNSUPPORTED");
    assert!(compile("unsigned long aidbg_arg(unsigned); int main(){return aidbg_arg(1);}",&d).is_err());
    assert!(compile("int recurse(int a){return a==0 ? 0 : recurse(a-1);}",&d).is_err());
    assert!(compile("int unsupported(int n){char big[8192];return big[n];}",&d).is_err());
}

#[test]
fn clear_retires_all_helpers_and_invalidates_prepared_entries() {
    let mut d=Definitions::default();
    let src="static int base=9; int next(void){return ++base;} int independent(int x){return x+1;}";
    d=d.extend(&compile(src,&d).unwrap(),PAGE).unwrap();
    let p=compile("int main(){return next();}",&d).unwrap();
    let mut h=Host::default();
    for n in [10,11]{
        let mut vm=bind(&mut h,p.clone(),&mut d).unwrap();
        assert_eq!(finish(&mut vm,&mut h).unwrap(),n);
    }
    let independent=compile("int main(){return independent(20);}",&d).unwrap();
    let mut vm=bind(&mut h,independent.clone(),&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),21);
    assert_eq!(d.clear(),["base","independent","next"]);
    for old in [p,independent] {
        assert_eq!(d.extend(&old,PAGE).unwrap_err().code,"C_PROGRAM_STALE");
    }
    assert!(compile("int main(){return next();}",&d).is_err());
    let unbound=compile("extern int next(void); int main(){return next();}",&d).unwrap();
    d=d.extend(&compile("int next(void){return 42;}",&d).unwrap(),PAGE).unwrap();
    assert_eq!(d.extend(&unbound,PAGE).unwrap_err().code,"C_PROGRAM_STALE");
    let p=compile("int main(){return next();}",&d).unwrap();
    let mut vm=bind(&mut h,p,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),42);
    assert!(compile("int main(){return independent(20);}",&d).is_err());
}

#[test]
fn extern_type_alias_and_call_identity() {
    let mut d=Definitions::default();
    d=d.extend(&compile("typedef unsigned Id; Id counter=3;",&d).unwrap(),PAGE).unwrap();
    let mut h=Host::default();
    let p=compile("extern unsigned counter;int main(){return ++counter;}",&d).unwrap();
    assert!(d.script_object(&p.imports[0]).unwrap());
    let mut vm=bind(&mut h,p,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),4);
    let call=compile("extern int f(void);int main(){return f();}",&d).unwrap();
    d=d.extend(&compile("int f(void){return 42;}",&d).unwrap(),PAGE).unwrap();
    assert_eq!(d.extend(&call,PAGE).unwrap_err().code,"C_PROGRAM_STALE");
}

#[test]
fn unreachable_loops_never_require_a_call() {
    let mut h=Host::default();
    let src="int f(void); int main(){int x=1;while(0){f();} for(x=3;0;f()){f();} do{++x;}while(0);return x;}";
    let p=compile(src,&Definitions::default()).unwrap();
    assert!(!p.requires_thread());
    assert_eq!(run(&mut h,src).unwrap(),4);
}

#[test]
fn preflight_discovers_remote_stores() {
    for statement in [
        "remote[1]=1;", "int *p=remote; *p=2;", "int *p=&remote[1]; ++*p;",
        "set(&remote[2]);", "for(int *p=remote; p<remote+2; ++p)*p=1;",
    ]{
        let src=format!("extern int remote[3]; void set(int*p){{*p=1;}} int main(){{{statement}}}");
        let p=compile(&src,&Definitions::default()).unwrap();
        assert!(p.imports[0].write,"{src}");
    }
}

#[test]
fn small_remote_records_reuse_plain_fields_only() {
    let def="struct H {unsigned tag, length; void *data;}; extern struct H h;";
    let mut host=Host::default();
    let scalar=format!("{def}int main(){{return h.length;}}");
    assert_eq!(run(&mut host,&scalar).unwrap(),37);
    assert_eq!(host.reads,[(4,4)]);
    for (qualifier,expected) in [("",1),("volatile",16)] {
        host.reads.clear();
        let src=format!("{def}int main(){{const {qualifier} struct H *p=&h;
            int n=0;for(int i=0;i<16;i++) n+=p->length;return n;}}");
        assert_eq!(run(&mut host,&src).unwrap(),37*16);
        assert_eq!(host.reads.len(),expected);
        assert_eq!(host.reads[0],if expected==1 {(0,16)} else {(4,4)});
    }
    host.reads.clear();
    let fields=format!("{def}int main(){{return h.length+(h.tag!=0)+(h.data!=0);}}");
    assert_eq!(run(&mut host,&fields).unwrap(),38);
    assert_eq!(host.reads,[(0,16)]);
    host.reads.clear();
    let mixed=fields.replace("unsigned tag, length;", "volatile unsigned tag; unsigned length;");
    assert_eq!(run(&mut host,&mixed).unwrap(),38);
    assert_eq!(host.reads.len(),3);
    host.reads.clear();
    let src=format!("{def}extern int change(void);int main(){{int x=h.length;change();return h.length-x;}}");
    let mut defs=Definitions::default();
    let mut vm=bind(&mut host,compile(&src,&defs).unwrap(),&mut defs).unwrap();
    assert!(matches!(vm.advance(&mut host,Duration::from_secs(1)).unwrap(),Step::Call{..}));
    host.bytes[4]=49;
    vm.resume(0).unwrap();
    assert_eq!(finish(&mut vm,&mut host).unwrap(),12);
    assert_eq!(host.reads,[(0,16),(0,16)]);
}

#[test]
fn slices_reuse_ordinary_reads_until_an_external_effect(){
    let src=r#"extern unsigned char table[10];
    int main(){unsigned sum=0;for(unsigned i=0;i<7000;i++){sum+=table[4];}return sum;}"#;
    for changed in [false,true] {
        let mut h=Host::default();
        let mut defs=Definitions::default();
        let mut vm=bind(&mut h,compile(src,&defs).unwrap(),&mut defs).unwrap();
        assert!(matches!(vm.advance(&mut h,Duration::from_secs(1)).unwrap(),Step::Yield));
        assert_eq!(h.reads,[(0,10)]);
        let seen=vm.stats.logical_reads as i32;
        assert!(seen>0 && seen<7000);
        if changed { h.bytes[4]=42; h.epoch+=1; }
        assert_eq!(finish(&mut vm,&mut h).unwrap(),7000*37+if changed{5*(7000-seen)}else{0});
        assert_eq!(h.reads.len(),1+usize::from(changed));
    }
}

// Run the same well-defined bodies through the system C compiler and the
// bytecode interpreter. All operands are local, so both sides see identical
// data. The host ABI chooses C plain-char signedness, alignment and padding.
#[test]
fn compare_native_c17() {
    let inputs=[
        "int n=0;int x=(n++,4);return n*10+x;",
        "int n=0;return (n++,n+5);",
        "int n=1;int x=(n++,0)?1:9;return n*10+x;",
        "int n=0;int x=(n++,0)||++n;return n*10+x;",
        "int n=0;int x=(n++,1)&&++n;return n*10+x;",
        "int n=0;return (n++?++n:++n)+5;",
        "int n=0;int x=sizeof(n++);return n+x;",
        "int n=0;int x=0&&(n++,3);return n+x;",
        "int n=0;int x=1||(n++,3);return n+x;",
        "unsigned char n=254; n+=4;return n;",
        "int n=-4;unsigned u=3; n/=u; return n;",
        "int n=-4;unsigned u=3; n%=u; return n;",
        "int n=-100;unsigned long u=2; n>>=u; return n;",
        "double x=2.0,y=3.0; int a=3; a+=x*y; return a;",
        "int a=4;double d=2.75; a*=d; return a;",
        "double a=-0.0;return !a && (a==0.0);",
        "unsigned long v=0x8000008000000001UL;float f=(float)v;return f>0x1p63f;",
        "long v=-0x4000004000000001L;float f=(float)v;return f < -0x1p62f;",
        "double x=4.625;return (int)(unsigned long)(x*1.25)+(int)(-x);",
        "float f=0.25f;float g=1.0f;return (int)(g/f)+(int)(f*2);",
        "unsigned char x=255; x>>=2; int y=-1;return x+y;",
        "unsigned int n=0;_Bool b=2;_Bool c=n++;b+=4;return (b<<1)+c+n;",
        "unsigned long n=0xff00001122334455UL;return (signed char)(n>>56);",
        "int n=3;int z=0;return n==3 ? (z++,n+z) : 100;",
        "int n=0;for(int i=2,j=4;i>=0;i--,j++)n+=i*j;return n;",
        "unsigned n=218; char x=n;return x;",
        "unsigned u=0x80000000; long x=-1; return (x<u)*10+(u<(unsigned)x);",
        "unsigned n=5;int s=-4; return n+s;",
        "int a[6]={1,2,3,4,5,6};int *p=a+5;return p[-2]+(p-a)+1[a];",
        "int a[2][3]={{2,3,4},{7,8,9}};return a[0][1]+a[1][2];",
        "int a[2][3]={{2,3,4},{7,8,9}};int (*p)[3]=a;return p[1][2]+(*p)[1];",
        "struct T{int n;char s[5];}t[2]={{1,\"hi\"},{2,\"ok\"}};return t[1].n+t[1].s[1];",
        "int a[]={1,2,3,4};int *p=a+4;int n=0;while(p!=a)n+=*--p;return n;",
        "int a[6]={[3]=7,[5]=5};return a[0]+a[3]+a[5];",
        "int x=4;int a[6]={[3]=x++,[5]=5};return a[0]+a[3]+a[5]+x;",
        "const char a[4]=\"abc\";return a[1]+a[3];",
        "struct P{char c;int d;}p={.d=5,.c=4};return p.d+sizeof p;",
        "struct P{unsigned x:3; signed y:5;} p={7,-8};p.x++;return p.x+10*p.y;",
        "struct P{int n;char c;} a={11,'b'},b=a,c={0};a.n=4;c=b=a;return c.c+b.n+c.n;",
        "struct P{int n;char c;} a={11,'b'},b=a;a.n=4;return b.c+b.n;",
        "struct P{int n;}; struct R{char c;struct P item;} a={2,{6}},b={0};b.item=a.item;return b.item.n;",
        "struct P{unsigned x:3;} p={7}; int n=++p.x;return p.x+10*n;",
        "struct P{unsigned x:3;} p={0}; unsigned v=10; int n=(p.x=v);return p.x+10*n;",
        "struct P{unsigned x:9; signed y:11;} p={10,-8};int n=3;p.y+=n;return p.x+10*p.y;",
        "struct __attribute__((packed)) P{char c;int d;}p={7,-11};p.d*=2;return sizeof p+p.d;",
        "struct P{unsigned x:29;unsigned y:11;unsigned z:1;}p={0,799,1};p.y-=200;return p.y+10*p.z;",
        "union U {int x;short y;};union U a={.y=5},b={0};b=a;return b.y;",
        "struct P {char tag; union {int x;unsigned y;};}; struct P a={'T',{.y=15}};return a.tag+a.y;",
        "int a=3;int *p=&a;int **pp=&p;return (long)**pp;",
        "unsigned int a[3]={1,2,3};unsigned int *p=a; *p++ *= 4;return *p+a[0];",
        "int p=10;{int p=20;int *q=&p;(*q)++;}return p;",
        "int a=1;int *p=&a;int **q=&p;**q+=3;return a;",
        "int a=111;int *p=&a;int y=(*p)++;return (y<<8)+a;",
        "int a=6,b=7;int *p=a<7?&a:&b;return ++*p;",
        "int a=2; int n=3; int *p=&(int){a+n}; (*p)++; return *p;",
        "int x=5; return ((struct P{int a,b;}){x,2}).b;",
        "int a=1,b=2;for(int i=0;i<10;++i){int t=a;a=b;b=t+b;}return a;",
        "int n=0;for(int i=1;i<9;i++) {if(i==2)continue; if(i==7)break; int a[2]={i,2*i};n+=a[1];}return n;",
        "int a=0; for(int i=0;i<4;i++){switch(i){case 1:a+=3;continue;case 2:a+=2;break;default:a+=4;}a++;}return a;",
        "int i=3,n=0;switch(i){case 1:n=1;break;case 3:case 4:n+=5;default:n++;}return n;",
        "int n=-3;switch(n){case -3:return 7;case 0:return 11;default:return 4;}",
        "int a=0;switch(++a){case 1:{int c[1]={55};a=c[0];break;}default:a+=11;}return a;",
        "int i=0;while(i<4){i++;if(i<3)continue;else break;}return i;",
        "int n=5; int k=0;for(int i=0;i<3;i++){int j=0;while(j++<n){k+=i; if(j==2)break;}}return k;",
        "int sum=0,i=0;do{if(++i==3)continue;sum+=i;}while(i<6);return sum;",
        "int i=0; for(;;){ if(i++==4)break;}return i;",
        "enum Color{red=-1,green=7};enum Color c=green;return c-red;",
        "int x=2;return _Generic(x,int:x+1,default:9);",
        "int x=3;return __builtin_offsetof(struct P{char c;unsigned m;},m)+_Alignof(double)+sizeof x;",
        "union U{int v; unsigned q;}; union U u={.v=42};return u.v;",
        "int a=0; int n=0; for (int i=0;i<5;i++) { a=3; int *p=&a; n+=(*p)++;} return n;",
    ];
    compare_native(&inputs);
}

#[test]
fn compare_integer_conversions() {
    // Both operand orders matter. In particular, a narrow unsigned type
    // promotes to int, and a compound assignment converts the result back
    // to the left operand's type before yielding its value.
    let types=["_Bool","char","signed char","unsigned char","short","unsigned short",
               "int","unsigned","long","unsigned long"];
    let mut bodies=Vec::new();
    for left in types {
        for right in types {
            let vars=format!("{left} x=({left})-13; {right} y=({right})7;");
            for expression in ["x+y","y-x","x*y","x/y","x%y","x<y","x^y","x<y?x:y"] {
                bodies.push(format!("{vars} return (int)(({expression}) & 0x7fffffffUL);"));
            }
            for op in ["+=","/=","%=","^="] {
                bodies.push(format!("{vars} unsigned long v=(x {op} y); return (int)((v+x) & 0x7fffffffUL);"));
            }
        }
    }
    compare_native(&bodies.iter().map(String::as_str).collect::<Vec<_>>());
}

fn compare_native(inputs:&[&str]) {
    let dir=tempfile::tempdir().unwrap();
    let source=dir.path().join("native.c");
    let executable=dir.path().join("native");
    let mut reference=String::from("#include <stdio.h>\n");
    for (i,body) in inputs.iter().enumerate() {
        reference+=&format!("static int test{i}(void){{{body}}}\n");
    }
    reference+="int main(void){\n";
    for i in 0..inputs.len(){reference+=&format!("printf(\"%d\\n\",test{i}());\n");}
    reference+="}\n";
    std::fs::write(&source,reference).unwrap();
    let compiler=std::env::var_os("CC").unwrap_or_else(||"cc".into());
    let status=std::process::Command::new(compiler).args(["-std=c17","-O1"]).arg(source)
        .arg("-o").arg(&executable).status().unwrap();
    assert!(status.success());
    let native=std::process::Command::new(executable).output().unwrap();
    assert!(native.status.success());
    let expect=String::from_utf8(native.stdout).unwrap().lines().map(|v|v.parse::<i32>().unwrap()).collect::<Vec<_>>();
    assert_eq!(expect.len(),inputs.len());
    let mut errors=vec![];
    let arch=if cfg!(target_arch="aarch64"){Arch::Aarch64}else{Arch::X86_64};
    let mut compiler=Compiler::new(arch,PAGE);
    for (&body,expected) in inputs.iter().zip(expect) {
        let mut defs=Definitions::default();
        let mut h=Host::default();
        let value=compiler.compile(&format!("int main(void){{{body}}}"),&mut (),&defs)
            .and_then(|p|bind(&mut h,Arc::new(p),&mut defs))
            .and_then(|mut vm|finish(&mut vm,&mut h));
        if value!=Ok(expected){errors.push(format!("{body} -> {value:?}, expected {expected}"));}
    }
    assert!(errors.is_empty(),"\n{}",errors.join("\n"));
}

#[test]
fn local_buffer_operations_are_checked_and_never_dispatch() {
    let mut h=Host::default();
    let body=r#"#include <string.h>
      int main(){
        char buf[64]; unsigned n=0;
        if(memset(buf,0,sizeof buf)!=buf)return 1;
        if(memcpy(buf,"abc",4)!=buf)return 2;
        memmove(buf+1,buf,3);
        if(memcmp(buf,"aabc",5)!=0)return 3;
        memset(&n,0xab,sizeof n);
        return n==0xabababab ? 0 : 4;
      }"#;
    assert_eq!(run(&mut h,body).unwrap(),0);
    assert!(h.reads.is_empty());
    assert_eq!(run(&mut h,"#include <string.h>\nint main(){char b[3]; memset(b,0,4);}").unwrap_err().code,"C_BOUNDS");
    assert_eq!(run(&mut h,"#include <string.h>\nint main(){char b[3]; memcpy(b,b+1,2);}").unwrap_err().code,"C_BOUNDS");
    let p=compile("#include <string.h>\nextern char buf[4];int main(){memset(buf,0,4);}",&Definitions::default()).unwrap();
    assert!(p.imports[0].write && p.functions.is_empty());
}

#[test]
fn sparse_rows_and_single_field_do_not_read_padding() {
    let mut h=Host{bytes:vec![0xa5;343*256],..Host::default()};
    for i in 0..343 {
        h.bytes[256*i+248..256*i+252].copy_from_slice(&(i as u32).to_le_bytes());
    }
    let pre="struct Wide {char pad[248]; unsigned id, extra;}; extern struct Wide wide[343];";
    for loop_ in ["for(int i=0;i<343;i++)","for(int i=342;i>=0;i--)"]{
        let s=format!("{pre} int main(void){{int sum=0; {loop_} sum+=wide[i].id; return sum;}}");
        h.reads.clear();
        assert_eq!(run(&mut h,&s).unwrap(),343*171);
        h.reads.sort();
        assert_eq!(h.reads,[(248,256*4),(256*256+248,87*4)]);
        h.short=true;
        h.reads.clear();
        assert_eq!(run(&mut h,&s).unwrap(),343*171);
        assert_eq!(h.reads.len(),343);
        h.short=false;
    }
    h.reads.clear();
    assert_eq!(run(&mut h,&format!("{pre} int main(void){{return wide[38].id;}}")).unwrap(),38);
    assert_eq!(h.reads,[(38*256+248,4)]);
    h.reads.clear();
    assert_eq!(run(&mut h,&format!("{pre} int main(void){{for(int i=0;i<0;i++)return wide[i].id;return 7;}}")).unwrap(),7);
    assert!(h.reads.is_empty());
}

#[test]
fn format_flags_stream_identity_and_counts(){
    let mut h=Host::default();
    let src=r#"int main(void) {
        return printf("%+07.2f %#.0f %.2e %.3g %.3g %.3G %#.3g %7.0d %hhd %hu %zx %td %jd",
            1.25, 2.0, -1.25, 0.000123, 0.0000123, 9999., 3., 0, -3, 123, (size_t)55, (ptrdiff_t)-4, (long)88);
    }"#;
    let n=run(&mut h,src).unwrap();
    assert_eq!(n as usize,h.out.len());
    assert_eq!(h.out,b"+001.25 2. -1.25e+00 0.000123 1.23e-05 1E+04 3.00         -3 123 37 -4 88");
    for src in [
        r#"int main(){FILE *stderr=stdout; fprintf(stderr,"hello");}"#,
        r#"int main(){FILE *stderr=0; fprintf(stderr,"hello");}"#,
        r#"int main(){printf("%hf",3.5);}"#,
        r#"int main(){printf("%ls","hello");}"#,
        r#"int main(){printf("%llf",1.25);}"#,
        r#"int main(){printf("%+x",42);}"#,
        r#"int main(){printf("%#d",42);}"#,
        r#"int main(){printf("%.3c",'a');}"#,
    ] {
        assert_eq!(compile(src,&Definitions::default()).unwrap_err().code,"C_FORMAT","{src}");
    }
    let oversized=format!("int main(){{puts(\"{}\");}}","a".repeat(4097));
    assert_eq!(compile(&oversized,&Definitions::default()).unwrap_err().code,"C_FORMAT");
    for (src,hint) in [
        (r#"int main(){printf("%u",123UL);}"#,"%lu"),
        (r#"int main(){printf("%d",(long)-42);}"#,"%ld"),
        (r#"int main(){printf("%x",sizeof(int));}"#,"%lx"),
        (r#"int main(){printf("%ld",42);}"#,"%d"),
    ]{
        let e=compile(src,&Definitions::default()).unwrap_err();
        assert_eq!(e.code,"C_FORMAT");
        assert!(e.message.contains(&format!("Use {hint} ")), "{e:?}");
    }
    h.out.clear();
    assert_eq!(run(&mut h,r#"int main(){return printf("%.0s",(char*)0);}"#).unwrap(),0);
    assert!(h.reads.is_empty() && h.out.is_empty());
}

#[test]
fn frame_edge_never_falls_back_to_remote_memory() {
    let mut h=Host::default();
    h.shared[PAGE..].fill(0x5a);
    for stmt in [
        "return *(unsigned *)(buf+4095);",
        "*(unsigned *)(buf+4095)=123;return 0;",
        "return *(buf+4096);",
        "return buf[-1];",
        "unsigned long i=~0UL;return ((unsigned*)buf)[i];",
        "unsigned long i=1UL<<62;return ((unsigned*)buf)[i];",
    ] {
        let src=format!("int main(void){{char buf[{PAGE}]={{0}};{stmt}}}");
        let error=run(&mut h,&src).unwrap_err();
        assert_eq!(error.code,"C_BOUNDS","{src} {error}");
        assert!(h.reads.is_empty());
        assert!(h.shared[PAGE..].iter().all(|&v|v==0x5a));
    }
    assert_eq!(run(&mut h,"int main(void){{char a[3072];a[0]=5;}{char b[3072];b[0]=7;return b[0];}}").unwrap(),7);
    assert!(h.shared[PAGE..].iter().all(|&v|v==0x5a));
}

#[test]
fn static_full_is_transactional_and_clear_reclaims_capacity() {
    let mut h=Host::default();
    let mut d=Definitions::default();
    let p=compile("unsigned char sentinel[4096]={[4095]=99};int main(void){return sentinel[4095];}",&d).unwrap();
    let mut vm=bind(&mut h,p,&mut d).unwrap();
    assert_eq!(finish(&mut vm,&mut h).unwrap(),99);
    assert_eq!(d.bytes(),PAGE);
    let extra=compile("unsigned char extra;",&d).unwrap();
    assert_eq!(d.extend(&extra,PAGE).unwrap_err().code,"C_STATIC_FULL");
    assert_eq!(d.count(),1);
    assert_eq!(h.shared[3*PAGE-1],99);
    d.clear();
    assert_eq!(d.extend(&extra,PAGE).unwrap().bytes(),1);
}

#[test]
fn copied_prototype_mentions_struct_tag() {
    let source=r#"extern "C" int get_status(unsigned key, const OptIf *port, unsigned *present);
        struct OptIf { unsigned package_type, panel_port, lane_bit_map; };
        int main(void) { return 0; }"#;
    let err=compile(source,&Definitions::default()).err().unwrap();
    let note=err.detail(source);
    assert!(note.contains("struct OptIf") && note.contains("before the prototype"),"{note}");
    let src="struct Pair {int a,b;}; extern Pair items[2]; int main(){ const Pair &p = items[0]; return 0; }";
    let err=compile(src,&Definitions::default()).unwrap_err();
    assert!(err.detail(src).contains("const Item *p = &items[i];"),"{err}");
}

#[test]
fn object_braces_reuse_c_initializer_rules() {
    for eq in ["=", ""] {
        let src=r#"
            #ifdef __cplusplus
            #error Expected C
            #endif
            struct Pair { int a, b; };
            static int sum(const Pair *p) { return p->a + p->b; }
            int main(void) {
                int n = 3;
                Pair empty EQ {}, p EQ {n++, -7}, q EQ {.b = 9};
                int arr[2] EQ {n, 2};
                return sum(&empty) + sum(&p) + sum(&q) + arr[0] + arr[1];
            }
        "#.replace("EQ",eq);
        assert_eq!(run(&mut Host::default(),&src).unwrap(),11);
    }
    for src in [
        "typedef int NotAnObject{1};",
        "struct Pair { int a, b; }; extern Pair obj{1,2};",
        "struct Pair { int a, b; }; int main(void){Pair p{.absent=3};return 0;}",
        "namespace n { int item; }",
        "class Box { public: int item; };",
        "int main(void){int n=1; int &r=n;return r;}",
    ] {
        assert!(compile(src,&Definitions::default()).is_err(),"{src}");
    }
}

#[test]
fn promoted_printf_width_precision_and_positions(){
    let mut h=Host::default();
    let n=run(&mut h,r#"int main(void){
        char buf[3]={'a','b','c'};
        short width=-5; unsigned char precision=3;
        int used=printf("%*.*s|%0*d|%*.*s|%.*f|%.*s|%.*s",
            width,precision++,"abcdef",4,-3,5,(int)sizeof buf,buf,1,2.25,-1,"end",0,(char*)0);
        return precision==4?used:-1;
    }"#).unwrap();
    assert_eq!(h.out,b"abc  |-003|  abc|2.2|end|");
    assert_eq!(n as usize,h.out.len());
    assert!(h.reads.is_empty());
    for (call,reason) in [
        (r#"printf("%.*s", "abc")"#,"expected 2"),
        (r#"printf("%*.*s",1, sizeof(long), "abc")"#,"argument 2"),
        (r#"printf("%*d",0.5,3)"#,"argument 1"),
        (r#"printf("%*.*s",1,3,42)"#,"argument 3"),
        (r#"printf("%.*c",2,'x')"#,"argument 2"),
    ] {
        let src=format!("\nint main(void){{\n    {call};\n}}");
        let e=compile(&src,&Definitions::default()).unwrap_err();
        assert_eq!(e.code,"C_FORMAT","{e:?}");
        assert!(e.message.contains(reason),"{e:?}");
        assert_eq!(e.position as usize,src.find("printf").unwrap(),"{e:?}");
    }
    for src in [r#"int main(){return printf("%*d",(-2147483647-1),1);}"#,
        r#"int main(){return printf("%.*s",4097,(char*)1);}"#,
        &format!(r#"int main(){{return printf("%.*s",-1,"{}");}}"#,"x".repeat(4097))] {
        h.out.clear();
        let e=run(&mut h,src).unwrap_err();
        assert_eq!(e.code,"C_FORMAT","{e:?}");
        assert_eq!(e.position as usize,src.find("printf").unwrap());
        assert!(h.out.is_empty() && h.reads.is_empty());
    }
}

#[test]
fn flush_is_local_and_requires_a_recognized_stream() {
    let mut h=Host::default();
    let code=r#"#include <stdio.h>
        int main(){
            fputs("abc",stdout);
            if(fflush(stdout))return 1;
            fputs("warning",stderr);
            if(fflush(stderr))return 2;
            return fflush(NULL);
        }"#;
    assert_eq!(run(&mut h,code).unwrap(),0);
    assert_eq!(h.out,b"abc");
    assert_eq!(h.err,b"warning");
    assert!(h.reads.is_empty());
    for src in ["int main(void){FILE *stdout=0;return fflush(stdout);}",
                "int main(void){return fflush((FILE*)1);}",
                "int main(void){FILE *f=stderr;return fflush(f);}"] {
        assert_eq!(compile(src,&Definitions::default()).unwrap_err().code,"C_FORMAT");
    }
}

#[test]
fn bare_struct_names_respect_c_scopes() {
    let mut h=Host::default();
    assert_eq!(run(&mut h,r#"
        struct Link { int n; Link *next; };
        int get(const Link *p) { return p->n; }
        int main(void) {
            Link pair[2]={{7,0},{8,0}};
            struct Link *p=(Link *)&pair[0];
            p->next=&pair[1];
            int sum=get(p)+get(p->next);
            { int Link=4; struct Link other={2,0}; sum+=Link+other.n; }
            return sum+sizeof(Link)==21+sizeof(struct Link);
        }
    "#).unwrap(),1);
    assert_eq!(run(&mut h,r#"
        struct Kind { int x; };
        typedef unsigned char Kind;
        int main(void) { Kind n=3; struct Kind obj={4}; return n+obj.x+sizeof(Kind); }
    "#).unwrap(),8);
    for src in ["struct A {int n;}; int main(){int A=4; A x; return 0;}",
                "union A {int n;}; int main(){A x; return 0;}",
                "enum A {N}; int main(){A x; return 0;}"] {
        assert!(compile(src,&Definitions::default()).is_err(),"{src}");
    }
}

#[test]
fn qualified_types_work_in_declarations_and_expressions(){
    struct Lookup;
    impl Types for Lookup {
        fn lookup(&mut self,kind:TypeName,name:&str)->Result<Option<u32>>{
            Ok(match (kind,name) {
                (TypeName::Struct,"Packet"|"Alias")=>Some(1),
                (TypeName::Typedef,"Alias")=>Some(4),
                (TypeName::Cpp,"app::Node")=>Some(1),
                (TypeName::Cpp,"std::vector<app::Node>")=>Some(2),
                (TypeName::Cpp,"std::pair<int,std::vector<app::Node>>")=>Some(3),
                _=>None,
            })
        }
        fn shape(&mut self,ty:u32)->Result<(Shape,Qualifiers)>{
            Ok((if ty==4 {Shape::Scalar(Scalar::UInt)}
                else {Shape::Record{size:ty*8,union:false,align:Some(8)}},Qualifiers::default()))
        }
        fn field(&mut self,ty:u32,name:&str)->Result<Option<Field>>{
            let offset=match (ty,name){(1,"tag")=>0,(1,"id")=>32,_=>return Ok(None)};
            Ok(Some(Field{ty:4,bit_offset:offset,bit_width:None}))
        }
        fn initializer_names(&mut self,ty:u32)->Result<Option<Vec<String>>> {
            Ok((ty==1).then(||vec!["tag".into(),"id".into()]))
        }
        fn alignment(&mut self,_:u32)->Result<Option<u32>>{Ok(Some(8))}
    }
    let mut cc=Compiler::new(Arch::X86_64,PAGE);
    let mut h=Host::default();
    let mut defs=Definitions::default();
    let mut run=|src:&str|->Result<i32>{
        let p=Arc::new(cc.compile(src,&mut Lookup,&defs)?);
        if !p.has_main() {
            defs=defs.extend(&p,PAGE)?;
            return Ok(0);
        }
        let mut vm=bind(&mut h,p,&mut defs)?;
        finish(&mut vm,&mut h)
    };
    assert_eq!(run(r#"extern Packet items[2]; int main(void){
        const struct Packet *p=(Packet *)&items[0];
        Packet copy=*p;
        return copy.id+sizeof(Packet)+sizeof(Alias)+sizeof(struct Alias);
    }"#).unwrap(),57);
    assert_eq!(run(r#"typedef app::Node NodeAlias; int main(void){
        extern const app::Node rows[3];
        const app::Node *p=(const app::Node*)&rows[0];
        int app=3;
        return p->id+sizeof(std::vector<app::Node>)+sizeof(std::pair<int,std::vector<app::Node>>)+app;
    }"#).unwrap(),80);
    assert_eq!(run("typedef app::Node NodeAlias; int main(){return sizeof(NodeAlias);}").unwrap(),8);
    assert_eq!(run("#define TYPE_NAME app::Node\n#define QUAL(x) app::x\n#define PLUS(n) ((n)+1)\nextern TYPE_NAME items[2]; int main(){return PLUS(items[0].id)+sizeof(QUAL(Node));}").unwrap(),46);
    // A typedef declared alongside main is private to that translation unit.
    assert!(run("int main(){return sizeof(NodeAlias);}").is_err());
    run("typedef app::Node NodeAlias;").unwrap();
    assert_eq!(run("int main(void){ Packet a{}; NodeAlias b{3,4}; return a.tag + a.id + b.tag*10 + b.id; }").unwrap(),34);
    // First use of 'id' must not make it the first positional initializer.
    assert_eq!(run(r#"extern app::Node table[2];
        int main(void){
            int first=table[0].id;
            NodeAlias p={1,2}, q={.id=9}, r={4};
            return first + p.tag + 10*p.id + q.tag + 100*q.id + r.id;
        }"#).unwrap(),958);
    let bad=run("int main(){std::vector<app::Node> x={1}; return 0;}").unwrap_err();
    assert!(bad.message.contains("declare") || bad.message.contains("Declare"),"{bad:?}");
    for src in ["int main(void){return sizeof(unknown::Type);}",
                "int main(void){return sizeof(app::);}",
                "int main(void){return sizeof(std::vector<app::Node);}"] {
        let e=run(src).unwrap_err();
        assert_eq!(e.code,"C_TYPE","{src} {e:?}");
    }
    let src="namespace demo {struct Node{unsigned id;};} int main(void){return 0;}";
    let e=run(src).unwrap_err();
    assert!(e.detail(src).contains("extern demo::Node"),"{e:?}");
}


mod debugger {
    use super::*;
    use aidbg_c::Control::*;
    fn execution(s:&str)->Site{Site::Break{tids:0,kind:BreakKind::Hardware,location:Location::Name(s.into())}}
    struct Frames;
    impl Types for Frames {
        fn frame_local(&mut self,name:&str,site:Option<&str>,siblings:&[&str])->Result<(u32,u64)> {
            if name=="tag" {assert_eq!(site,Some("B"));}
            if name=="samples" {assert_eq!(siblings,["a"]);}
            if name=="payload" {
                return Ok(match site {
                    Some("A")=>(2,201), // int[3]
                    Some("B")=>(1,202), // int
                    _=>panic!("payload has no type outside its entry block"),
                });
            }
            let id=if name=="samples"{2}else{1};
            Ok((id,100+id as u64))
        }
        fn lookup(&mut self,_:TypeName,_:&str)->Result<Option<u32>> {Ok(None)}
        fn shape(&mut self,id:u32)->Result<(Shape,Qualifiers)> {
            Ok((if id==2 {Shape::Array{element:1,count:3}}else{Shape::Scalar(Scalar::Int)},Qualifiers::default()))
        }
        fn field(&mut self,_:u32,_:&str)->Result<Option<Field>>{Ok(None)}
        fn alignment(&mut self,_:u32)->Result<Option<u32>>{Ok(None)}
    }

    fn program(src:&str)->Result<Arc<Program>> {
        Compiler::new(Arch::X86_64,PAGE).compile(
            &format!("#include <aidbg.h>\n{src}"),&mut Frames,&Definitions::default()).map(Arc::new)
    }

    fn exercise(src:&str,expected:Vec<(Control,Vec<u64>,u64)>)->Result<i32>{
        let mut host=Host::default();
        let mut vm=bind(&mut host,program(src)?,&mut Definitions::default())?;
        for (want,expected_args,value) in expected {
            let step=vm.advance(&mut host,Duration::from_secs(1))?;
            let Step::Control{op,args,..}=step else{panic!("expected {want:?}, got {step:?}")};
            assert_eq!(op,want);
            assert_eq!(args,expected_args);
            match op {
                Item(kind)=>{
                    let mut data=vec![0;kind.size() as usize];
                    data[..8].copy_from_slice(&value.to_le_bytes());
                    vm.resume_capture(data)?;
                }
                Capture{size,..}=>{
                    let data=(0..size/4).flat_map(|i|(i+value as u32).to_le_bytes()).collect();
                    vm.resume_capture(data)?;
                }
                _=>vm.resume(value)?,
            }
        }
        finish(&mut vm,&mut host)
    }

    #[test]
    fn gdb_literals_use_the_current_c_scope_and_only_read() {
        let src=r#"#include <aidbg.h>
            #define SHOW(x) aidbg_gdb(x)
            int main(void) {
                struct R { int x; unsigned ok:1; int a[2]; } r = {-2,1,{4,9}};
                int i=0, *empty=0;
                SHOW("p r; p/x r.x; p r.a[i]; " "print /u r.ok; p ';'");
                {int i=1; aidbg_gdb("p r.a[i]; p empty && *empty; p 1.25f");}
                for(i=0;i<2;++i) aidbg_gdb("p i + 10");
                char name[]="ok";
                return aidbg_gdb("x/s name; p i");
            }"#;
        let mut host=Host::default();
        assert_eq!(run(&mut host,src).unwrap(),0);
        assert_eq!(String::from_utf8(host.out).unwrap(),
            "{x = -2, ok = 1, a = {4, 9}}\n0xfffffffe\n4\n1\n59\n9\n0\n1.25\n10\n11\n\"ok\"\n2\n");
        assert!(host.reads.is_empty());
    }

    #[test]
    fn gdb_literal_printf_and_examine_share_checked_c_expressions() {
        let src=r#"#include <aidbg.h>
            extern unsigned words[4];
            int main(void) {
                unsigned char i=1;
                float scale=1.25f;
                aidbg_gdb("printf \"i=%u; x=%.2f\\n\", i, scale; x/2wu words+i");
                return aidbg_gdb("printf \"value=\"; x/1gx &words[i]; p words[i]");
            }"#;
        let mut host=Host::default();
        assert_eq!(run(&mut host,src).unwrap(),0);
        assert_eq!(String::from_utf8(host.out).unwrap(),concat!(
            "i=1; x=1.25\n0x123456782004: 37\n0x123456782008: 0\n",
            "value=0x123456782004: 0x25\n37\n"));
        for query in [r#"printf \"%n\", &i"#,r#"printf \"%u\", foo()"#,"printf s, i","x/65gx words","frame 64; p i","x/1i $pc","python print(1)"] {
            let src=format!(r#"int foo(void); int main(void){{int i=1;return aidbg_gdb("{query}");}}"#);
            assert!(program(&src).is_err(),"{query}");
        }
    }

    #[test]
    fn gdb_literal_rejects_dynamic_commands_and_side_effects_at_compile_time() {
        for stmt in [
            r#"const char *s="p n"; aidbg_gdb(s);"#,
            r#"aidbg_gdb(n ? "p n" : "bt");"#,
            r#"aidbg_gdb("p n\0; continue");"#,
            r#"aidbg_gdb("p n += 1");"#,
            r#"aidbg_gdb("p 0 && n++");"#,
            r#"aidbg_gdb("p n; p sizeof(foo())");"#,
            r#"aidbg_gdb("p 1 ? n : foo()");"#,
            r#"aidbg_gdb("p aidbg_run_in_target(foo())");"#,
            r#"aidbg_gdb("p n"); aidbg_gdb("p n trailing");"#,
            r#"aidbg_gdb("p/x");"#,
        ] {
            let src=format!("int foo(void); int main(void){{int n=0; {stmt} return 0;}}");
            let e=program(&src).err().unwrap_or_else(||panic!("accepted {stmt}"));
            assert_eq!(e.code,"C_GDB","{stmt} {e:?}");
        }
        let batch="p 1;".repeat(16);
        assert!(program(&format!(r#"int main(void){{return aidbg_gdb("{batch}");}}"#)).is_ok());
        for text in [format!("{batch}p 2"),format!("p 1{}"," ".repeat(1022))] {
            let e=program(&format!(r#"int main(void){{return aidbg_gdb("{text}");}}"#)).err().unwrap();
            assert_eq!(e.code,"C_GDB");
        }
    }

    #[test]
    fn gdb_query_captures_only_reached_names_and_shares_a_snapshot() {
        let src=r#"int main(void) {
            aidbg_pause(one(10),50) {
                int scale=2;
                aidbg_gdb("p scale == 0 && missing; p value*scale; p value + $pc");
            }
            return 0;
        }"#;
        assert_eq!(exercise(src,vec![
            (Pause(PauseScope::One),vec![10,50],0),
            (Capture{name:"value".into(),key:101,size:4},vec![],20),
            (Reg("pc".into()),vec![],2),
            (Leave,vec![],0),
        ]).unwrap(),0);
    }

    #[test]
    fn duration_literals_are_lp64_integer_constant_expressions() {
        let src=r#"
            #define SAMPLE 500ms
            #if 1min != 60s
            #error "preprocessor unit conversion"
            #endif
            _Static_assert(_Generic(1ns, uint64_t:1, default:0), "uint64_t");
            _Static_assert(1h+30min == 5400000000000UL, "hours");
            _Static_assert(1s == 1000ms && 1ms == 1000us && 1us == 1000ns, "units");
            _Static_assert(18446744073709551615ns == UINT64_MAX, "max");
            _Static_assert(0x10ms == 16ms && 010us == 8us, "integer bases");
            int main(void){
                uint64_t duration=1h+30min;
                uint64_t timeout=SAMPLE;
                const char *text="1h 500ms";
                return duration/1min==90 && timeout+1s==1500ms && text[1]=='h' && 0s==0;
            }"#;
        assert_eq!(run(&mut Host::default(),src).unwrap(),1);
        for literal in ["5124096h","18446744073709551616ns","18446744074s","0.1s","2msUL","3mins","4ULLs"] {
            let src=format!("int main(void){{ return {literal} != 0; }}");
            assert!(program(&src).is_err(),"{literal}");
        }
    }

    #[test]
    fn foreach_single_statement_keeps_c_scope_and_else_binding(){
        let src=r#"int main(void){
            int t=2, sum=0;
            if(t)
                aidbg_foreach(t in aidbg_threads())
                    if(t.tid==1) continue;
                    else if(t.tid==2) break;
                    else sum+=t.tid;
            return sum+t;
        }"#;
        assert_eq!(exercise(src,vec![
            (Threads,vec![],1),(Item(Info::Thread),vec![],1),
            (Advance,vec![],1),(Item(Info::Thread),vec![],40),
            (Advance,vec![],1),(Item(Info::Thread),vec![],2),(EndIter,vec![],0),
        ]).unwrap(),42);
    }

    #[test]
    fn foreach_unbraced_helper_return_releases_both_iterators(){
        let src=r#"int sample(void){
            aidbg_pause(one(41),40){
                aidbg_foreach(t in aidbg_threads())
                    aidbg_foreach(f in aidbg_frames(2))
                        if(f.index) return t.tid+f.index;
            }
            return -1;
        }
        int main(void){return sample();}"#;
        assert_eq!(exercise(src,vec![
            (Pause(PauseScope::One),vec![41,40],0),(Threads,vec![],1),(Item(Info::Thread),vec![],41),
            (Control::Frames{names:false,source:false},vec![2],1),(Item(Info::Frame),vec![],0),
            (Advance,vec![],1),(Item(Info::Frame),vec![],1),
            (EndIter,vec![],0),(EndIter,vec![],0),(Leave,vec![],0),
        ]).unwrap(),42);
    }

    #[test]
    fn foreach_borrows_one_const_row_and_invalidates_its_address(){
        let src=r#"int main(){
            int in=1, tid=2, once=3, hardware=4, software=5;
            aidbg_foreach(thread in aidbg_threads()){
                if(thread.tid==123) continue;
                const aidbg_thread_info *p=&thread;
                in+=p->tid;
                break;
            }
            return in+tid+once+hardware+software;
        }"#;
        let rows=vec![(Threads,vec![],1),(Item(Info::Thread),vec![],123),
            (Advance,vec![],1),(Item(Info::Thread),vec![],27),(EndIter,vec![],0)];
        assert_eq!(exercise(src,rows).unwrap(),42);
        let src=r#"int main(){
            const aidbg_thread_info *old=0;
            aidbg_foreach(t in aidbg_threads()){
                if(old)return old->tid;
                old=&t;
            }
            return -1;
        }"#;
        let stale=exercise(src,vec![(Threads,vec![],1),(Item(Info::Thread),vec![],1),
            (Advance,vec![],1),(Item(Info::Thread),vec![],2)]).unwrap_err();
        assert_eq!(stale.code,"C_BOUNDS");
    }

    #[test]
    fn once_consumes_one_hit_and_evaluates_options_in_source_order(){
        let src=r#"int main(){
            int i=1, value=0;
            const char *site="B";
            aidbg_listen(once){
                aidbg_breakpoint("A",tid(i++,i++,i++),hardware){value=1;continue;}
                aidbg_breakpoint(site,software,tid(i+3)){
                    struct request *req=aidbg_arg(0);
                    if(req)value=38;
                }
            }
            return value+i;
        }"#;
        let wait=Wait{window:Window::Default{once:true},sites:vec![
            Site::Break{kind:BreakKind::Hardware,location:Location::Name("A".into()),tids:3},
            Site::Break{kind:BreakKind::Software,location:Location::Name("B".into()),tids:1},
        ]};
        for (index,result) in [(0,5),(1,42)]{
            let mut ops=vec![(wait.clone(),vec![0,1,2,3,7],1),(Hit(0),vec![],u64::from(index==0))];
            if index==1{ops.push((Arg,vec![0],REMOTE));}
            ops.push((Leave,vec![],0));
            assert_eq!(exercise(src,ops).unwrap(),result);
        }
    }

    #[test]
    fn explicit_timeout_continues_without_reinstalling_the_listener(){
        let src=r#"int main(){
            uint64_t timeout=500ms;
            int hits=0, expired=0;
            aidbg_listen {
                aidbg_breakpoint("A"){ ++hits; }
                aidbg_timeout(timeout+1s){ if(++expired==1)continue; break; }
            }
            return 40*hits+expired;
        }"#;
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Timeout{once:false},sites:vec![execution("A")]},vec![1_500_000_000],1),
            (Hit(0),vec![],0),(Next,vec![],1),
            (Hit(0),vec![],1),(Next,vec![],1),
            (Hit(0),vec![],0),(Leave,vec![],0),
        ]).unwrap(),42);
    }

    #[test]
    fn frame_fields_only_pay_for_requested_symbolization(){
        for (expr,names,source) in [
            ("f.index + f.pc + f.sp",false,false),
            ("f.function[0] + f.module[0]",true,false),
            ("f.line",true,true),
            ("f.file[0]",true,true),
            ("f.truncated",true,true),
            ("((const unsigned char *)&f)[0]",true,true),
        ] {
            let src=format!(r#"int main(void){{
                aidbg_listen {{ aidbg_breakpoint("A"){{aidbg_foreach(f in aidbg_frames(4)){{return {expr};}}}} }}
                return 0;
            }}"#);
            let p=program(&src).unwrap();
            let walk=p.controls().find_map(|(c,_)|if let Control::Frames{names,source}=c{
                Some((*names,*source))
            }else{None});
            assert_eq!(walk,Some((names,source)),"{expr}");
        }
    }

    #[test]
    fn thread_frame_iterator_scopes_and_single_evaluation(){
        let src=r#"int main(void){
            int i=2, n=0;
            aidbg_pause(all,40){
                aidbg_foreach(t in aidbg_threads()){
                    if(t.tid==1)continue;
                    aidbg_thread(t.tid){
                        aidbg_foreach(f in aidbg_frames(i++)){
                            aidbg_frame(f.index,"B"){target_local tag; n=t.tid+tag;}
                            break;
                        }
                    }
                    break;
                }
            }
            return i==3?n:-1;
        }"#;
        assert_eq!(exercise(src,vec![
            (Pause(PauseScope::All),vec![40],0),(Threads,vec![],1),
            (Item(Info::Thread),vec![],1),(Advance,vec![],1),(Item(Info::Thread),vec![],2),(Select,vec![2],0),
            (Control::Frames{names:false,source:false},vec![2],1),(Item(Info::Frame),vec![],1),(Frame(Some("B".into())),vec![1],0),
            (Capture{name:"tag".into(),key:101,size:4},vec![],40),
            (Unframe,vec![],0),(EndIter,vec![],0),(Unselect,vec![],0),(EndIter,vec![],0),(Leave,vec![],0),
        ]).unwrap(),42);
    }

    #[test]
    fn dynamic_locations_and_event_arms(){
        let src=r#"#include <signal.h>
        #include <sys/syscall.h>
        int main(){
            const char *name="libdemo.so!site"; uintptr_t pc=4096;
            aidbg_listen {
                aidbg_breakpoint(pc++){return -1;}
                aidbg_breakpoint(name, software){return -2;}
                aidbg_watchpoint((int*)0x2000,4,AIDBG_WRITE){return aidbg_watch_info()->after;}
                target_signal(SIGUSR1){return aidbg_siginfo()->si_signo + pc-4096;}
                aidbg_catch_syscall(SYS_openat,AIDBG_EXIT){ return aidbg_syscall_info()->result; }
            }
            return 0;
        }"#;
        let wait=Wait{window:Window::Default{once:false},sites:vec![Site::Break{tids:0,kind:BreakKind::Hardware,location:Location::Address},
            Site::Break{tids:0,kind:BreakKind::Software,location:Location::Name("libdemo.so!site".into())},
            Site::Watch,Site::Signal,Site::Syscall]};
        assert_eq!(exercise(src,vec![
            (wait,vec![0,4096,8192,4,1,10,257,2],1),
            (Hit(0),vec![],0),(Hit(1),vec![],0),(Hit(2),vec![],0),(Hit(3),vec![],1),
            (Item(Info::Signal),vec![],10),
        ]).unwrap(),11);
        let arm=Compiler::new(Arch::Aarch64,PAGE).compile(
            "#include <sys/syscall.h>\n_Static_assert(SYS_openat==56);int main(void){return SYS_gettid;}",&mut Frames,&Definitions::default());
        assert!(arm.is_ok(),"{:?}",arm.err());
    }

    #[test]
    fn iterator_and_event_misuse_is_local(){
        for stmt in [
            "aidbg_foreach(t in aidbg_threads()){} return t.tid;",
            "aidbg_foreach(t in aidbg_threads()){t.tid=1;}",
            "aidbg_foreach(t in aidbg_threads()) continue; return t.tid;",
            "aidbg_foreach(t in aidbg_threads()) t.tid=1;",
            "aidbg_foreach(t in aidbg_threads()) int x=t.tid;",
            "aidbg_foreach(t in aidbg_threads()) break; continue;",
            "aidbg_foreach(f in aidbg_frames(2)){}",
            "aidbg_pause(one(1),10) return 0;",
            "aidbg_listen(once){ aidbg_breakpoint(\"work\") break; }",
            "aidbg_frame(0){}",
            "aidbg_pause(one(1),10){aidbg_sleep_ms(2);}",
            "aidbg_listen { aidbg_breakpoint(\"work\"){aidbg_siginfo();} }",
            "aidbg_gdb((char*)1);",
            "aidbg_gdb(\"p/x $pc\");",
        ] {assert!(program(&format!("int main(){{ {stmt} return 0;}}")).is_err(),"{stmt}")}
        let bad=program("int main(void){return __builtin_return_address(0)!=0;}").err().unwrap();
        assert!(bad.message.contains("aidbg_bt(3)") && bad.message.contains("aidbg_reg") && bad.message.contains("aidbg_frames"),"{bad:?}");
        let bad="int main(){int x=7;aidbg_watchpoint(&x,4,AIDBG_WRITE,10){}return 9;}";
        assert_eq!(exercise(bad,vec![]).unwrap_err().code,"C_LOCATION_INVALID");
    }

    #[test]
    fn full_pause_syntax_and_loop_edges() {
        let src=r#"int main(void){
            int n=0;
            if(0) aidbg_pause(all, 50) { n=1; } else n=22;
            for(int i=0;i<2;i++) {
                aidbg_pause(some(i+2, 4), 9) {
                    aidbg_thread(4) {
                        n+=aidbg_tid();
                        if(!i)continue;
                        break;
                    }
                }
                return 99;
            }
            aidbg_pause(all,10) { n++; }
            aidbg_pause(one(5),20) { return n+aidbg_tid(); }
            return 1;
        }"#;
        let mut ops=vec![];
        for i in 0..2 {
            ops.extend([(Pause(PauseScope::Some),vec![i+2,4,9],0),(Select,vec![4],0),
                (Tid,vec![],4),(Unselect,vec![],0),(Leave,vec![],0)]);
        }
        ops.extend([(Pause(PauseScope::All),vec![10],0),(Leave,vec![],0),
            (Pause(PauseScope::One),vec![5,20],0),(Tid,vec![],5)]);
        assert_eq!(exercise(src,ops).unwrap(),36);
    }
    #[test]
    fn group_distributes_one_hit_and_preserves_state() {
        let src=r#"int sample(int n){return n+1;}
            int main(void){
                int n=0;
                aidbg_listen {
                    aidbg_breakpoint("A"){n=sample(n);continue;}
                    aidbg_breakpoint("B"){target_local tag;return tag+n;}
                }
                return -1;
            }"#;
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Default{once:false},sites:vec![execution("A"),execution("B")]},vec![0],1),
            (Hit(0),vec![],1),(Next,vec![],1),(Hit(0),vec![],0),
            (Capture{name:"tag".into(),size:4,key:101},vec![],41),
        ]).unwrap(),42);
    }

    #[test]
    fn entry_names_expand_before_binding_each_frame_and_timeout_runs_once() {
        let src=r#"
            #define PRODUCE "A"
            #define CONSUME "B"
            int main(void){
                int ms=50, sum=0;
                aidbg_listen {
                    aidbg_timeout(ms++ * 1ms) {break;}
                    aidbg_breakpoint(PRODUCE) {target_local payload; sum=payload[1];}
                    aidbg_breakpoint(CONSUME) {target_local payload; sum+=payload; break;}
                }
                return ms==51 ? sum : -1;
            }"#;
        let a=Hit(0);
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Timeout{once:false},sites:vec![execution("A"),execution("B")]},vec![50_000_000],1),
            (a.clone(),vec![],1),(Capture{name:"payload".into(),size:12,key:201},vec![],20),
            (Next,vec![],1),(a,vec![],0),(Hit(1),vec![],1),(Capture{name:"payload".into(),size:4,key:202},vec![],21),
            (Leave,vec![],0),
        ]).unwrap(),42);
    }

    #[test]
    fn group_dispatch_and_break_follow_c_nesting() {
        let src=r#"int main(void) {
            int n=0;
            aidbg_listen {
                aidbg_breakpoint("A") { return -1; }
                aidbg_breakpoint("B") {
                    target_local tag;
                    for(int i=0;i<3;i++){ if(i==1) break; n+=tag; }
                    switch(n){case 21:continue; default:break;}
                    break;
                }
                aidbg_breakpoint("C") { n+=21; }
            }
            return n;
        }"#;
        let a=Hit(0);
        let b=Hit(1);
        let tag=Capture{name:"tag".into(),size:4,key:101};
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Default{once:false},sites:vec![execution("A"),execution("B"),execution("C")]},vec![0],1),
            (a.clone(),vec![],0),(b.clone(),vec![],1),(tag.clone(),vec![],21),(Next,vec![],1),
            (a.clone(),vec![],0),(b.clone(),vec![],0),(Next,vec![],1),
            (a,vec![],0),(b,vec![],1),(tag,vec![],1),(Leave,vec![],0),
        ]).unwrap(),43);
    }

    #[test]
    fn helper_return_closes_only_the_observation_it_owns() {
        let src=r#"int inner(void){return aidbg_tid();}
            int read_one(void){aidbg_listen { aidbg_breakpoint("A"){return inner();} }return -1;}
            int main(void){
                int id=read_one();
                if(id>0) aidbg_listen { aidbg_breakpoint("B"){target_local tag;return id+tag;} }
                else aidbg_listen { aidbg_breakpoint("C"){return 5;} }
                return 0;
            }"#;
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Default{once:false},sites:vec![execution("A")]},vec![0],1),(Tid,vec![],12),(Leave,vec![],0),
            (Wait{window:Window::Default{once:false},sites:vec![execution("B")]},vec![0],1),
            (Capture{name:"tag".into(),size:4,key:101},vec![],30),
        ]).unwrap(),42);
        assert_eq!(exercise(src,vec![
            (Wait{window:Window::Default{once:false},sites:vec![execution("A")]},vec![0],0),
            (Wait{window:Window::Default{once:false},sites:vec![execution("C")]},vec![0],1),
        ]).unwrap(),5);
    }

    #[test]
    fn breakpoint_arms_on_entry_and_leaves_on_break() {
        let src=r#"int main(void){
            int sum=0;
            if(0) aidbg_listen { aidbg_breakpoint("C"){return -1;} }
            aidbg_listen {
                aidbg_breakpoint("B") {
                    target_local tag;
                    if(tag==0)continue;
                    sum+=tag;
                    if(sum==42)break;
                }
            }
            return sum;
        }"#;
        let wait=Wait{window:Window::Default{once:false},sites:vec![execution("B")]};
        let tag=Capture{name:"tag".into(),size:4,key:101};
        assert_eq!(exercise(src,vec![(wait.clone(),vec![0],0)]).unwrap(),0);
        assert_eq!(exercise(src,vec![(wait.clone(),vec![0],1),
            (tag.clone(),vec![],0),(Next,vec![],1),(tag.clone(),vec![],20),
            (Next,vec![],1),(tag.clone(),vec![],22),(Leave,vec![],0)]).unwrap(),42);
        assert_eq!(exercise(src,vec![(wait,vec![0],1),(tag,vec![],3),(Next,vec![],0)]).unwrap(),3);
    }

    #[test]
    fn a_stopped_frame_expires_before_the_next_hit() {
        let src=r#"int main(void){
            const int *prev=0;
            aidbg_listen {
                aidbg_breakpoint("B"){
                    if(prev) return *prev;
                    target_local tag;
                    prev=&tag;
                }
            }
            return -1;
        }"#;
        let result=exercise(src,vec![
            (Wait{window:Window::Default{once:false},sites:vec![execution("B")]},vec![0],1),
            (Capture{name:"tag".into(),size:4,key:101},vec![],41),(Next,vec![],1),
        ]);
        assert_eq!(result.unwrap_err().code,"C_BOUNDS");
    }

    #[test]
    fn reject_ambiguous_group_forms_before_arming() {
        for body in [
            r#"aidbg_listen {}"#,
            r#"aidbg_listen(2) { aidbg_breakpoint("A"){} }"#,
            r#"aidbg_breakpoint("A"){}"#,r#"aidbg_breakpoint("A",10){}"#,
            r#"aidbg_software_breakpoint("A",10){}"#, r#"aidbg_wait(10){aidbg_breakpoint("A"){}}"#,
            r#"aidbg_listen { if(1)aidbg_breakpoint("A"){} }"#,
            r#"aidbg_listen { aidbg_breakpoint("A"){} aidbg_breakpoint("A"){} }"#,
            r#"aidbg_listen { aidbg_breakpoint("A"){aidbg_listen {aidbg_breakpoint("B"){}}}}"#,
            r#"aidbg_listen { aidbg_breakpoint("A"){aidbg_pause(all,20){}}}"#,
            r#"aidbg_pause(one(2),10){aidbg_listen{aidbg_breakpoint("B"){}}}"#,
            r#"aidbg_listen {int count=0; aidbg_breakpoint("B"){count++;}}"#,
            r#"aidbg_listen {aidbg_breakpoint(""){}}"#,r#"aidbg_listen {aidbg_breakpoint(0.5){}}"#,
            r#"aidbg_listen {aidbg_breakpoint("B",10){}}"#,
            r#"aidbg_timeout(2s){break;}"#,r#"aidbg_listen{aidbg_timeout(1s){break;}}"#,
            r#"aidbg_listen{aidbg_breakpoint("B"){} aidbg_timeout(1s){} aidbg_timeout(2s){}}"#,
            r#"aidbg_listen{aidbg_breakpoint("B"){} aidbg_timeout(0){}}"#,
            r#"aidbg_listen{aidbg_breakpoint("B"){} aidbg_timeout(-1){}}"#,
            r#"aidbg_listen{aidbg_breakpoint("B"){} aidbg_timeout(1s){aidbg_tid();}}"#,
            r#"aidbg_listen{aidbg_breakpoint("B"){} aidbg_timeout(1s){aidbg_arg(0);}}"#,
            r#"aidbg_pause(one(2),10){aidbg_arg(0);}"#,
            r#"aidbg_iter(t in aidbg_threads()){}"#,
        ] {
            assert!(program(&format!("int main(void){{{body}return 0;}}")).is_err(),"{body}");
        }
        for options in ["hardware, software","software, hardware","hardware, hardware",
            "tid(1), tid(2)","tid(1,1)","tid(0)","tid(-1)","tid()","tid(1.5)","soft","1s"] {
            let src=format!(r#"int main(){{aidbg_listen {{aidbg_breakpoint("A",{options}){{}}}}}}"#);
            assert!(program(&src).is_err(),"{options}");
        }
    }

    #[test]
    fn standalone_entry_points_at_the_listener_even_with_loop_control() {
        for jump in ["break","continue"] {
            let src=format!(r#"int main(void){{aidbg_breakpoint("A"){{{jump};}}return 0;}}"#);
            let err=program(&src).expect_err("breakpoints must be direct listener arms");
            assert_eq!(err.code,"C_CONTROL");
            assert!(err.message.contains("aidbg_listen(once)"));
        }
    }

    #[test]
    fn argument_diagnostic_shows_pointer_to_integer_conversion(){
        let src=r#"int main(){aidbg_listen(once){aidbg_breakpoint("A"){
            unsigned sequence=aidbg_arg(1);
            return sequence;
        }} return 0;}"#;
        let err=compile(src,&Definitions::default()).unwrap_err();
        assert!(err.detail(src).contains("(unsigned)(uintptr_t)aidbg_arg(1)"),"{err}");
    }

    #[test]
    fn retired_call_forms_give_a_statement_example() {
        for body in [
            r#"if(aidbg_wait(20)){if(aidbg_hit("A"))return 1;}"#,
            r#"while(aidbg_wait(20)){if(aidbg_hit("B"))break;}"#,
            r#"if(aidbg_hit("B"))return 1;"#,
            r#"if(aidbg_breakpoint("B",10))return 2;"#,
            r#"extern int aidbg_hit(const char *);return aidbg_hit("B");"#,
        ] {
            let src=format!("int main(void){{{body}return 0;}}");
            let err=program(&src).expect_err("a breakpoint cannot be a function call");
            let text=err.diagnostic(&format!("#include <aidbg.h>\n{src}"));
            assert!(text.contains("aidbg_listen(once) { aidbg_breakpoint(\"work\") {"),"{text}");
        }
    }

    #[test]
    fn main_hands_the_result_to_the_owner_before_resume() {
        let pause=(Pause(PauseScope::One),vec![5,20],0);
        let src="int main(){aidbg_pause(one(5),20){return aidbg_tid();} return -1;}";
        assert_eq!(exercise(src,vec![pause.clone(),(Tid,vec![],5)]).unwrap(),5);
        let src="int sample(){aidbg_pause(one(5),20){return aidbg_tid();}return -1;} int main(){return sample()+1;}";
        assert_eq!(exercise(src,vec![pause,(Tid,vec![],5),(Leave,vec![],0)]).unwrap(),6);
    }

    #[test]
    fn local_arrays_keep_bounds_and_sizeof_in_assignments() {
        let src="int main(){int n;aidbg_pause(one(3),12){target_local a;target_local samples;n=sizeof(samples)/sizeof(samples[0]);return a+samples[n-1];}}";
        let p=program(src).unwrap();
        assert!(!p.requires_thread());
        assert_eq!(exercise(src,vec![(Pause(PauseScope::One),vec![3,12],0),
            (Capture{name:"a".into(),key:101,size:4},vec![],9),
            (Capture{name:"samples".into(),key:102,size:12},vec![],30)]).unwrap(),41);
    }

    #[test]
    fn rejected_before_an_effect() {
        for body in ["aidbg_pause {}", "aidbg_pause() {}", "aidbg_pause(all,0){}","aidbg_pause(all,751){}",
            "aidbg_pause(one(-1),5){}","aidbg_pause(some(7,7),1){}","aidbg_pause(some(),1){}",
            "aidbg_pause(one(7),1);","aidbg_pause(all,8){aidbg_tid();}",
            "aidbg_thread(8){}","aidbg_pause(all,8){aidbg_pause(one(4),2){}}",
            "aidbg_pause(all,8){extern int getpid(void);getpid();}",
            "target_local a;","aidbg_pause(one(3),2){target_local int a;}",
            "aidbg_pause(one(3),2){target_local a;a=2;}","aidbg_reg(\"pc\");"] {
            assert!(program(&format!("int main(){{{body} return 0;}}")).is_err(),"{body}");
        }
    }
    #[test]
    fn expired_or_escaped_frame_references_are_invalid() {
        for (body,leave) in [
            ("{target_local a;p=&a;}return *p;",false),
            ("target_local a;p=&a;}return *p;{",true),
            ("target_local a;p=&a;return *(((const int*)p)+1);",false),
            ("target_local a;return test(&a);",false),
            ("target_local a;*(int*)&a=9;",false),
        ] {
            let mut ops=vec![(Pause(PauseScope::One),vec![5,10],0),(Capture{name:"a".into(),key:101,size:4},vec![],42)];
            if leave {ops.push((Leave,vec![],0));}
            let src=format!("extern int test(const int*);int main(void){{const int *p;aidbg_pause(one(5),10){{{body}}}return 0;}}");
            assert_eq!(exercise(&src,ops).unwrap_err().code,"C_BOUNDS","{src}");
        }
    }
}
