// The script's C stack and static storage share a backing, never a lifetime.
use crate::shared::Mapping;
use aro_pipeline::{Callee,Linkage,Program,Result,Shared};
use std::sync::{Arc,Weak};

pub struct Symbols {
    pub functions:[u64;3],
    pub module:String,
    pub base:u64,
    pub word:u64,
}

impl Symbols {
    // The MVP resolves one exported scalar from the fixture and its actual
    // module-relative address. Explicit locations override name lookup.
    fn resolve(&self,name:&str,location:Option<&str>)->Result<u64> {
        if let Some(location)=location {
            let (module,rva)=location.split_once("+0x").ok_or("expected module+0xRVA")?;
            let offset=u64::from_str_radix(rva,16)?;
            if module==self.module && self.base.checked_add(offset)==Some(self.word) {
                return Ok(self.word);
            }
            return Err(format!("unresolved fixture location {location}").into());
        }
        if name=="target_word" {return Ok(self.word);}
        Err(format!("unresolved extern {name}").into())
    }

    fn defined(&self,name:&str)->bool {
        matches!(name,"ports"|"target_word") || Callee::ALL.iter().any(|c|c.name()==name)
    }
}

struct Allocation {
    owner:Weak<Program>,
    name:String,
    signed:bool,
    exported:bool,
    address:u64,
}

pub struct Storage {
    pub mapping:Mapping,
    pub symbols:Symbols,
    sp:usize,
    objects:Vec<Allocation>,
}

impl Storage {
    pub fn new(mapping:Mapping,symbols:Symbols)->Self {
        Self{mapping,symbols,sp:0,objects:Vec::new()}
    }

    pub fn used(&self)->usize {self.sp}
    pub fn static_count(&self)->usize {self.objects.len()}

    pub fn push(&mut self,words:usize)->Result<u64> {
        let base=self.mapping.remote+self.sp as u64;
        if words>(self.mapping.page()-self.sp)/4 {return Err("C stack overflow".into());}
        self.sp+=words*4;
        Ok(base)
    }
    pub fn pop(&mut self,base:u64,words:usize) {
        assert_eq!(base+words as u64*4,self.mapping.remote+self.sp as u64);
        self.sp-=words*4;
    }

    // Resolve every symbol and check capacities before publishing a definition.
    // One compiled program can run again without repeating initializers.
    pub fn bind(&mut self,program:&Arc<Program>)->Result<Vec<u64>> {
        let owner=Arc::downgrade(program);
        let mut bindings=Vec::new();
        let mut pending=Vec::new();
        let static_base=self.mapping.remote+self.mapping.page() as u64;
        for object in &program.objects {
            let name=&object.name;
            let named=self.objects.iter().find(|entry|entry.name==*name);
            if let Linkage::Extern(location)=&object.linkage {
                if location.is_none() && let Some(found)=named.filter(|a|a.exported) {
                    if found.signed!=object.signed {
                        let ty=if found.signed {"int"} else {"unsigned"};
                        return Err(format!("incompatible extern {name}, use extern {ty} {name};").into());
                    }
                    bindings.push(found.address);
                } else {
                    if location.is_none() && name=="target_word" && object.signed {
                        return Err("incompatible extern target_word, use extern unsigned target_word;".into());
                    }
                    bindings.push(self.symbols.resolve(name,location.as_deref())?);
                }
                continue;
            }
            if let Some(found)=self.objects.iter().find(|a|a.name==*name && a.owner.ptr_eq(&owner)) {
                bindings.push(found.address);
                continue;
            }
            if !matches!(object.linkage,Linkage::BlockStatic(_)) &&
               (named.is_some() || self.symbols.defined(name)) {
                if named.is_some_and(|a|!a.exported) {
                    return Err(format!("duplicate global '{name}' (file static), choose another name").into());
                }
                let ty=if named.is_some_and(|a|a.signed) {"int"} else {"unsigned"};
                return Err(format!("duplicate global '{name}', rename or use extern {ty} {name}; or extern {ty} {name}@module+0xRVA;").into());
            }
            let initial=match object.linkage {
                Linkage::Global(v)|Linkage::Internal(v)|Linkage::BlockStatic(v)=>v,
                Linkage::Extern(_)=>unreachable!(),
            };
            let index=self.objects.len()+pending.len();
            if index>=self.mapping.page()/4 {return Err("static storage full".into());}
            let address=static_base+(index*4) as u64;
            let exported=matches!(object.linkage,Linkage::Global(_));
            pending.push((Allocation{owner:owner.clone(),name:name.clone(),signed:object.signed,exported,address},initial));
            bindings.push(address);
        }
        for (entry,initial) in pending {
            self.mapping.write(entry.address,initial)?;
            self.objects.push(entry);
        }
        Ok(bindings)
    }

    pub fn clear(&mut self)->Result<usize> {
        let count=self.objects.len();
        for entry in &self.objects {self.mapping.write(entry.address,0)?;}
        self.objects.clear();
        Ok(count)
    }
}

impl Shared for Storage {
    fn contains(&self,addr:u64)->bool {
        let Some(off)=addr.checked_sub(self.mapping.remote) else {return false};
        let page=self.mapping.page() as u64;
        off%4==0 && (off<self.sp as u64 || (page..page+self.objects.len() as u64*4).contains(&off))
    }

    fn load(&self,addr:u64)->Result<u32> {
        if !self.contains(addr) {return Err("read outside live shared storage".into());}
        self.mapping.read(addr)
    }
    fn store(&mut self,addr:u64,value:u32)->Result<()> {
        if !self.contains(addr) {return Err("write outside live shared storage".into());}
        self.mapping.write(addr,value)
    }
}
