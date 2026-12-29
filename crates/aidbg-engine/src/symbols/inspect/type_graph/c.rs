//! Demand-driven type facts for the C compiler. Per-image names map to
//! offsets or integer constants. Type handles live for one check only.
use super::*;
use crate::script::session::target::{TypeSource, cdef::Namespace};
use aidbg_expr::c_types::{Field, Qualifiers, Scalar, Shape, TypeName};
use gimli::DebugInfoOffset as Cu;
use std::cell::Cell;

mod frames;
pub(super) use frames::FrameNames;

type Location = (Cu,Offset);
type Image = offline::DwarfImage;
type Handle = u32;

// File-scope enumerators occupy the ordinary identifier namespace. Include
// unnamed enums and coalesce repeated header definitions only when they agree.
#[derive(Default)]
pub(super) struct EnumConstants(BTreeMap<String,Option<i128>>);

impl EnumConstants {
    fn get(&self,label:&str)->Result<Option<i128>> {
        match self.0.get(label) {
            Some(None)=>Err(ambiguous_enum(label)),
            value=>Ok(value.copied().flatten()),
        }
    }
}

fn ambiguous_enum(label:&str)->Box<dyn std::error::Error+Send+Sync> {
    error(format!("ambiguous DWARF enum constant {label:?}. Check its enum with ptype and declare the intended value in C"))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Void,
    Die(usize,Cu,Offset),
    Graph(usize,usize),
    Dimension(Handle,u32),
}

#[derive(Default)]
pub(super) struct Members {
    direct: BTreeMap<String,Offset>,
    // Anonymous records and bases are fallback scopes, in declaration order.
    parents: Vec<Offset>,
    layout: Vec<Offset>,
    // Reused between submissions. No lazy field types are instantiated here.
    batch: std::sync::OnceLock<bool>,
}

pub struct CTypes<'a> {
    source: Option<&'a TypeSource>,
    namespace: &'a Namespace,
    images: Vec<Image>,
    all_images: bool,
    graphs: Vec<Graph>,
    ids: BTreeMap<Key,Handle>,
    keys: Vec<Key>,
    deadline: Instant,
    scans: IndexStats,
}

/// Work done in the foreground by the lazy adapter. A separate background
/// DWARF indexer may supply names without a local DIE scan.
#[derive(Default)]
struct IndexStats {
    indexed:Cell<u64>,
    names:Cell<u64>,
    members:Cell<u64>,
}

impl<'a> CTypes<'a> {
    pub fn new(source:Option<&'a TypeSource>, namespace:&'a Namespace, deadline:Instant)->Self {
        Self { source, namespace, deadline, images:vec![], all_images:false, graphs:vec![], ids:BTreeMap::new(), keys:vec![],scans:IndexStats::default() }
    }

    pub fn take_scan_counts(&self)->(u64,u64,u64){
        (self.scans.indexed.take(),self.scans.names.take(),self.scans.members.take())
    }

    fn check(&self)->Result<()> {
        if Instant::now() >= self.deadline || self.keys.len()>16384 {
            return Err(error("C type search exceeded its compilation budget"));
        }
        Ok(())
    }

    fn id(&mut self,key:Key)->Handle {
        *self.ids.entry(key).or_insert_with(||{
            let id=self.keys.len() as u32 + 1;
            self.keys.push(key);
            id
        })
    }

    fn key(&self,id:Handle)->Result<Key> {
        self.check()?;
        self.keys.get(id.wrapping_sub(1) as usize).copied().ok_or_else(||error("unknown C type handle"))
    }

    fn graph(&mut self,g:Graph)->Handle {
        let key=Key::Graph(self.graphs.len(),g.root);
        self.graphs.push(g);
        self.id(key)
    }

    fn load(&mut self)->Result<&[Image]> {
        if !self.all_images {
            // A frame may already have registered its own image. Preserve
            // its index when a subsequent name lookup needs other modules.
            let mut images=self.images.clone();
            let mut push=|image:&Image|{
                if !images.iter().any(|old:&Image|Arc::ptr_eq(&old.data,&image.data)) {
                    images.push(image.clone());
                }
            };
            match self.source {
                None=>(),
                Some(TypeSource::File(file))=>push(&file.image),
                Some(TypeSource::Live{root,start,dwarf,..})=>{
                    if start_ticks(root)?!=*start {return Err(error("debugger target changed"))}
                    for attached in dwarf.iter().rev() {push(&attached.image)}
                    let exe=fs::metadata(root.join("exe")).ok();
                    for module in modules::read(root)? {
                        self.check()?;
                        let Ok(cached)=cache::live_image(root,&module,exe.as_ref()) else {continue};
                        if let Some(data)=cached.separate.as_ref().or(cached.primary.as_ref()) {
                            push(&Image{data:data.clone(),path:module.path(),bias:0});
                        }
                    }
                }
                Some(TypeSource::Core(core))=>{
                    for attached in core.attached_dwarf.read().unwrap_or_else(|e|e.into_inner()).iter().rev() {
                        push(&attached.image);
                    }
                    for image in core.mapped_debug_images(None)? {push(&image)}
                }
            }
            self.images=images;
            self.all_images=true;
        }
        Ok(&self.images)
    }

    pub fn enumerator(&mut self,label:&str)->Result<Option<i128>> {
        self.check()?;
        let deadline=self.deadline;
        self.load()?;
        let mut found=None;
        for image in &self.images {
            if let Some(value)=image.c_enumerator(label,deadline,&self.scans)? {
                if found.is_some_and(|old|old!=value) {return Err(ambiguous_enum(label))}
                found=Some(value);
            }
        }
        Ok(found)
    }

    pub fn lookup(&mut self,kind:TypeName,label:&str)->Result<Option<Handle>> {
        self.check()?;
        if label.is_empty() || label.len()>1024 {return Err(error("invalid C type name"))}
        let spelling=match kind {
            TypeName::Struct=>format!("struct {label}"),
            TypeName::Union=>format!("union {label}"),
            _=>label.to_string()
        };
        if kind!=TypeName::Cpp && let Some(g)=self.namespace.get(&spelling)
            && !matches!(g.nodes[g.root], Node::Function{..}|Node::Incomplete{..}) {
            return Ok(Some(self.graph(g)));
        }
        let deadline=self.deadline;
        self.load()?;
        let images=&self.images;
        let mut found=Vec::new();
        for (index,image) in images.iter().enumerate() {
            for (cu,die) in image.c_named(kind,label,deadline,&self.scans)? {
                found.push((index,cu,die));
                if found.len()>128 {return Err(error(format!("too many declarations of {spelling}")))}
            }
        }
        let mut chosen=0;
        let mut records=Vec::new();
        if found.len()>1 {
            // Keep the most complete proven layout. A common forward declaration
            // must never hide a disagreement between two full definitions.
            let mut best:Option<Graph>=None;
            for (index,&(i,cu,offset)) in found.iter().enumerate() {
                let dwarf=images[i].data.borrow();
                let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
                let graph=images[i].graph_at(&dwarf,&unit,offset,deadline,false)?;
                if let Some(old)=&best {
                    if !old.same_layout(&graph) && !old.completes(&graph) {
                        if !graph.completes(old) {
                            return Err(error(format!("ambiguous C type {spelling:?} in {} (CU {:#x}) and {} (CU {:#x}). Provide its C declaration",
                                old.module.display(),found[chosen].1.0,graph.module.display(),cu.0)));
                        }
                        chosen=index;
                        best=Some(graph);
                    }
                } else {best=Some(graph)}
                // Share record identities only. Typedef and qualifier DIEs
                // keep their own spelling and qualifiers.
                if let Ok(entry)=underlying(&unit,offset)
                    && matches!(entry.tag(),gimli::DW_TAG_structure_type|gimli::DW_TAG_union_type|gimli::DW_TAG_class_type)
                    && let Some(tag)=name(&dwarf,&unit,&entry)? {
                    records.push((index,Key::Die(i,cu,entry.offset()),entry.tag(),tag));
                }
            }
        }
        if let Some(TypeSource::Core(core))=self.source
            && kind!=TypeName::Cpp && let Some(g)=core.lookup_btf(&spelling)? {
            if !found.is_empty(){return Err(error(format!("ambiguous DWARF/BTF type {spelling:?}")))}
            return Ok(Some(self.graph(g)))
        }
        let Some(&(i,cu,die))=found.get(chosen) else{return Ok(None)};
        if let Some((_,key,kind,name))=records.iter().find(|r|r.0==chosen) {
            // A field or target_local may already have exposed a different
            // CU's copy to Aro. Preserve that handle in either lookup order.
            let equivalent=||records.iter().filter(|(n,_,k,s)|found[*n].0==i && k==kind && s==name);
            let known=equivalent().find_map(|(_,key,_,_)|self.ids.get(key).copied());
            let id=known.unwrap_or_else(||self.id(*key));
            for (_,other,_,_) in equivalent() {self.ids.entry(*other).or_insert(id);}
        }
        Ok(Some(self.id(Key::Die(i,cu,die))))
    }

    fn image(&self,index:usize)->Image { self.images[index].clone() }

    fn array(&mut self,mut element:Handle,dimensions:&[u64])->Result<Shape> {
        let (outer,inner)=dimensions.split_first().ok_or("incomplete array type")?;
        for &n in inner.iter().rev(){element=self.id(Key::Dimension(element,u32::try_from(n)?))}
        Ok(Shape::Array{element,count:u32::try_from(*outer)?})
    }

    pub fn shape(&mut self,id:Handle)->Result<(Shape,Qualifiers)> {
        let mut q=Qualifiers::default();
        let shape=match self.key(id)? {
            Key::Void=>Shape::Scalar(Scalar::Void),
            Key::Dimension(element,count)=>Shape::Array{element,count},
            Key::Graph(i,r)=>{
                let g=self.graphs[i].clone();
                match &g.nodes[r] {
                    Node::Function{..}=>Shape::Subroutine,
                    Node::Pointer{element}=>Shape::Pointer(self.id(Key::Graph(i,*element))),
                    Node::Array{element,dimensions}=>{
                        let element=self.id(Key::Graph(i,*element));
                        self.array(element,dimensions)?
                    }
                    Node::Aggregate{size,align,union,..}=>Shape::Record{union:*union,size:u32::try_from(*size)?,align:Some(u32::try_from(*align)?)},
                    other=>Shape::Scalar(scalar(other,None)?)
                }
            }
            Key::Die(i,cu,die)=>{
                let image=self.image(i);
                let dwarf=image.data.borrow();
                let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
                let entry=unit.entry(die)?;
                let child=||->Result<Key>{
                    let attr=resolved_attr(&unit,&entry,gimli::DW_AT_type,0)?;
                    Ok(if attr.is_none() {Key::Void} else {
                        Key::Die(i,cu,reference(&unit,attr).ok_or("type reference outside DWARF unit")?)
                    })
                };
                match entry.tag() {
                    gimli::DW_TAG_typedef|gimli::DW_TAG_restrict_type|gimli::DW_TAG_const_type|
                    gimli::DW_TAG_volatile_type|gimli::DW_TAG_atomic_type=>{
                        q.constant=entry.tag()==gimli::DW_TAG_const_type;
                        q.volatile=entry.tag()==gimli::DW_TAG_volatile_type;
                        q.atomic=entry.tag()==gimli::DW_TAG_atomic_type;
                        Shape::Alias(self.id(child()?))
                    }
                    gimli::DW_TAG_subroutine_type=>Shape::Subroutine,
                    gimli::DW_TAG_pointer_type=>Shape::Pointer(self.id(child()?)),
                    gimli::DW_TAG_array_type=>{
                        let element=self.id(child()?);
                        self.array(element,&array_dimensions(&unit,&entry)?)?
                    }
                    gimli::DW_TAG_structure_type|gimli::DW_TAG_class_type|gimli::DW_TAG_union_type=>{
                        let union=entry.tag()==gimli::DW_TAG_union_type;
                        if !is_definition(&entry) {
                            let label=name(&dwarf,&unit,&entry)?.ok_or("incomplete DWARF record")?;
                            let target=self.lookup(if union{TypeName::Union}else{TypeName::Struct},&label)?
                                .ok_or_else(||error(format!("no definition for incomplete record {label}")))?;
                            Shape::Alias(target)
                        } else {
                            Shape::Record{union,size:u32::try_from(type_size(&unit,&entry,0)?)?,align:explicit_align(&entry)}
                        }
                    }
                    gimli::DW_TAG_base_type|gimli::DW_TAG_enumeration_type=>{
                        let g=image.graph_at(&dwarf,&unit,die,self.deadline,true)?;
                        Shape::Scalar(scalar(&g.nodes[g.root],name(&dwarf,&unit,&entry)?.as_deref())?)
                    }
                    _=>return Err(error(format!("unsupported DWARF C type {:?}",entry.tag()))),
                }
            }
        };
        Ok((shape,q))
    }

    /// Only a brace initializer needs declaration order. The lazy field
    /// table is ordered by first use, never by offset or by spelling.
    pub fn initializer_names(&self,id:Handle)->Result<Option<Vec<String>>> {
        match self.key(id)? {
            Key::Die(i,cu,die)=>{
                let image=self.image(i);
                let dwarf=image.data.borrow();
                let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
                let lookup=Lookup{image:&image,dwarf:&dwarf,unit:&unit,cu,deadline:self.deadline,scans:&self.scans};
                let parent=underlying(&unit,die)?;
                if parent.tag()!=gimli::DW_TAG_structure_type {return Ok(None)}
                let index=lookup.members(parent.offset())?;
                if !index.parents.is_empty() || index.layout.len()!=index.direct.len() {
                    return Ok(None)
                }
                let mut names=Vec::with_capacity(index.layout.len());
                for &at in &index.layout {
                    let member=unit.entry(at)?;
                    if member.attr_value(gimli::DW_AT_artificial)==Some(AttributeValue::Flag(true)) {
                        return Ok(None)
                    }
                    let Some(label)=name(&dwarf,&unit,&member)? else{return Ok(None)};
                    names.push(label);
                }
                Ok(Some(names))
            }
            Key::Graph(i,node)=>{
                let Node::Aggregate{fields,bases,union:false,..}=&self.graphs[i].nodes[node] else{return Ok(None)};
                if !bases.is_empty() {return Ok(None)}
                Ok(fields.iter().map(|f|f.name.clone()).collect())
            }
            _=>Ok(None)
        }
    }

    pub fn field(&mut self,id:Handle,member:&str)->Result<Option<Field>> {
        let field=match self.key(id)? {
            Key::Die(i,cu,die)=>{
                let image=self.image(i);
                let dwarf=image.data.borrow();
                let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
                let lookup=Lookup{image:&image,dwarf:&dwarf,unit:&unit,cu,deadline:self.deadline,scans:&self.scans};
                let Some((ty,bit_offset,bit_width))=lookup.field(die,member,0)? else {return Ok(None)};
                Field{ty:self.id(Key::Die(i,cu,ty)),bit_offset,bit_width}
            }
            Key::Graph(i,node)=>{
                let Some((ty,bit_offset,bit_width))=graph_field(&self.graphs[i],node,member,0)? else {return Ok(None)};
                Field{ty:self.id(Key::Graph(i,ty)),bit_offset,bit_width}
            }
            _=>return Err(error("C member lookup needs a record"))
        };
        Ok(Some(field))
    }

    pub fn may_batch(&self,id:Handle)->bool {
        let check=||->Result<bool>{
            // The Type System's normalized graph does not preserve all
            // member qualifiers. It remains eligible for exact scalar reads.
            let Key::Die(i,cu,die)=self.key(id)? else {return Ok(false)};
            let image=self.image(i);
            let dwarf=image.data.borrow();
            let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
            let lookup=Lookup{image:&image,dwarf:&dwarf,unit:&unit,cu,deadline:self.deadline,scans:&self.scans};
            lookup.plain(die,0,&mut BTreeMap::new())
        };
        check().unwrap_or(false)
    }

    /// An extern can use an unqualified alias for an object whose DWARF
    /// declaration has stronger qualifiers. Check the variable as well as
    /// the element type. This optimization must never delay an evaluation
    /// for an unbounded scan of debug data or run on a stopped thread.
    pub fn plain_object(&mut self,label:&str,module:Option<&str>)->bool {
        let deadline=self.deadline.min(Instant::now()+std::time::Duration::from_millis(100));
        let mut check=||->Result<bool>{
            // The ELF lookup has already selected the owner, even in BSS.
            // A cold scan of unrelated system libraries can exhaust this
            // budget and their file-local variables can have the same name.
            // Explicitly attached DWARF may have a different path.
            if let (Some(TypeSource::Live{root,start,dwarf,..}),Some(path))=(self.source,module)
                && dwarf.is_empty() {
                let path=std::path::Path::new(path);
                if let Some(image)=self.images.iter().find(|i|i.path==path) {
                    return self.plain_in(image,label,deadline)
                }
                if start_ticks(root)?!=*start {return Ok(false)}
                let mut modules=modules::read(root)?.into_iter().filter(|m|m.path()==path);
                let Some(owner)=modules.next() else{return Ok(false)};
                if modules.next().is_some(){return Ok(false)}
                let exe=fs::metadata(root.join("exe")).ok();
                let cache=cache::live_image(root,&owner,exe.as_ref())?;
                let Some(data)=cache.separate.as_ref().or(cache.primary.as_ref()) else {
                    return Ok(true) // A stripped image relies on the explicit declaration.
                };
                let image=Image{data:data.clone(),path:owner.path(),bias:0};
                return self.plain_in(&image,label,deadline)
            }
            self.load()?;
            for image in &self.images {
                if !self.plain_in(image,label,deadline)? {return Ok(false)}
            }
            Ok(true)
        };
        check().unwrap_or(false)
    }

    fn plain_in(&self,image:&Image,label:&str,deadline:Instant)->Result<bool> {
        if Instant::now()>=deadline{return Ok(false)}
        let dwarf=image.data.borrow();
        let found=image.data.lookup(&dwarf,label,None,None,deadline,|dwarf,unit,candidate|{
            let cu=unit.header.debug_info_offset().ok_or("not a DWARF compilation unit")?;
            let ty=typedef_target(unit,&unit.entry(candidate.offset)?)?;
            Lookup{image,dwarf,unit,cu,deadline,scans:&self.scans}.plain(ty,0,&mut BTreeMap::new())
        })?;
        match found {Some((_,plain))=>plain,None=>Ok(true)}
    }

    pub fn alignment(&self,id:Handle)->Result<Option<u32>> {
        match self.key(id)? {
            Key::Die(i,cu,die)=>{
                let image=self.image(i);
                let dwarf=image.data.borrow();
                let unit=dwarf.unit(dwarf.unit_header(cu)?)?;
                let lookup=Lookup{image:&image,dwarf:&dwarf,unit:&unit,cu,deadline:self.deadline,scans:&self.scans};
                lookup.alignment(die,0,&mut BTreeMap::new())
            }
            Key::Graph(i,r)=>match self.graphs[i].nodes[r] {
                Node::Aggregate{align,..}=>Ok(Some(u32::try_from(align)?)),
                _=>Ok(None)
            }
            _=>Ok(None),
        }
    }
}

fn scalar(node:&Node,spelling:Option<&str>)->Result<Scalar> {
    let Node::Scalar{scalar,character,boolean,..}=node else {
        if matches!(node,Node::Void){return Ok(Scalar::Void)}
        return Err(error("expected a supported C scalar type"));
    };
    if *boolean{return Ok(Scalar::Bool)}
    if *character{return Ok(Scalar::Char)}
    let long_long=spelling.is_some_and(|s|s.contains("long long"));
    Ok(match scalar.as_str(){
        "i8"=>Scalar::SignedChar,"u8"=>Scalar::UnsignedChar,
        "i16"=>Scalar::Short,"u16"=>Scalar::UShort,
        "i32"=>Scalar::Int,"u32"=>Scalar::UInt,
        "i64" if long_long=>Scalar::LongLong,"u64" if long_long=>Scalar::ULongLong,
        "i64"=>Scalar::Long,"u64"=>Scalar::ULong,
        "f32"=>Scalar::Float,"f64"=>Scalar::Double,
        _=>return Err(error(format!("unsupported C scalar {scalar}"))),
    })
}

fn explicit_align(entry:&Die<'_>)->Option<u32> {
    let align=entry.attr_value(gimli::DW_AT_alignment)?.udata_value()?;
    u32::try_from(align).ok().filter(|n|n.is_power_of_two())
}

fn accepts(kind:TypeName,tag:gimli::DwTag)->bool {
    match kind {
        TypeName::Typedef=>tag==gimli::DW_TAG_typedef,
        TypeName::Struct=>matches!(tag,gimli::DW_TAG_structure_type|gimli::DW_TAG_class_type),
        TypeName::Union=>tag==gimli::DW_TAG_union_type,
        TypeName::Cpp=>matches!(tag,gimli::DW_TAG_typedef|gimli::DW_TAG_structure_type|
            gimli::DW_TAG_class_type|gimli::DW_TAG_union_type|gimli::DW_TAG_enumeration_type)
    }
}

impl Image {
    // Only an unresolved value expression pays for this index. The ordinary
    // type index deliberately omits enumerator DIEs and anonymous types.
    fn c_enumerator(&self,label:&str,deadline:Instant,stats:&IndexStats)->Result<Option<i128>> {
        if let Some(index)=&self.graphs().c_enums {
            stats.indexed.set(stats.indexed.get()+1);
            return index.get(label);
        }
        let dwarf=self.data.borrow();
        if !cache::may_contain_name(&dwarf,label) {return Ok(None)}
        let mut index=EnumConstants::default();
        let mut units=dwarf.units();
        let mut scanned=0;
        let mut bytes=0;
        while let Some(header)=units.next()? {
            let unit=dwarf.unit(header)?;
            if !cache::c_unit(&unit)? && !cache::cpp_unit(&unit)? {continue}
            let mut entries=unit.entries_raw(None)?;
            let mut entry=Die::null();
            let mut visible=false;
            while !entries.is_empty() {
                scanned+=1;
                stats.names.set(stats.names.get()+1);
                if scanned%128==0 && (scanned>MAX_DIES*8 || Instant::now()>=deadline) {
                    return Err(error("DWARF enum search exceeded its compilation budget"))
                }
                let mut probe=entries.clone();
                let Some(abbrev)=probe.read_abbreviation()? else {entries=probe;continue};
                if !matches!(abbrev.tag(),gimli::DW_TAG_enumeration_type|gimli::DW_TAG_enumerator) {
                    probe.skip_attributes(abbrev.attributes())?;
                    entries=probe;
                    continue;
                }
                entries.read_entry(&mut entry)?;
                if entry.tag()==gimli::DW_TAG_enumeration_type {
                    visible=entry.depth()==1 && is_definition(&entry)
                        && !matches!(entry.attr_value(gimli::DW_AT_enum_class),Some(AttributeValue::Flag(true)));
                    continue;
                }
                if !visible || entry.depth()!=2 {continue}
                let Some(key)=name(&dwarf,&unit,&entry)? else {continue};
                let value=enumerator_value(&entry);
                let slot=index.0.entry(key).or_insert_with_key(|key|{
                    bytes+=key.len()+128;
                    value
                });
                if *slot!=value {*slot=None}
                if bytes>cache::GRAPH_BYTES {return Err(error("DWARF enum index exceeded its size budget"))}
            }
        }
        self.graphs().c_enums.get_or_insert(index).get(label)
    }

    fn c_named(&self,kind:TypeName,label:&str,deadline:Instant,stats:&IndexStats)->Result<Vec<Location>> {
        self.data.schedule();
        let qualified=kind==TypeName::Cpp;
        if !qualified && let Some(locations)=self.data.type_locations(label) {
            let values:Vec<_>=locations.iter().filter(|(_,_,tag)|accepts(kind,*tag))
                .take(129).map(|&(cu,die,_)|(cu,die)).collect();
            if !values.is_empty(){stats.indexed.set(stats.indexed.get()+1);}
            return Ok(values);
        }
        let key=format!("{kind:?} {label}");
        if let Some(locations)=self.graphs().c_names.get(&key) {
            if !locations.is_empty(){stats.indexed.set(stats.indexed.get()+1);}
            return Ok(locations.clone())
        }
        let dwarf=self.data.borrow();
        if !qualified && !cache::may_contain_name(&dwarf,label) {return Ok(vec![])}
        let mut units=dwarf.units();
        let mut found=vec![];
        let mut scanned=0;
        let canonical=qualified.then(||crate::cpp_names::standard_type_alias(label)).flatten();
        let compact=label.replace(' ',"");
        while let Some(header)=units.next()? {
            let Some(cu)=header.debug_info_offset() else {continue};
            let abbrevs=dwarf.abbreviations(&header)?;
            if qualified && cache::unscoped_unit(header.entries(&abbrevs).next_dfs()?) {continue}
            let unit=Unit::new_with_abbreviations(&dwarf,header,abbrevs)?;
            let mut entries=unit.entries();
            let mut scopes=Vec::<(_,String)>::new();
            while let Some(entry)=entries.next_dfs()? {
                scanned+=1;
                stats.names.set(stats.names.get()+1);
                if scanned%128==0 {
                    if !qualified && self.data.type_locations(label).is_some() {
                        return self.c_named(kind,label,deadline,stats);
                    }
                    if scanned>MAX_DIES || Instant::now()>=deadline {
                        return Err(error(format!("DWARF search for {label:?} exceeded its compilation budget")))
                    }
                }
                let tag=entry.tag();
                let scope=qualified && matches!(tag,gimli::DW_TAG_namespace|gimli::DW_TAG_structure_type|
                    gimli::DW_TAG_class_type|gimli::DW_TAG_union_type);
                let candidate=accepts(kind,tag) && is_definition(entry);
                if !candidate && !scope {continue}
                let depth=entry.depth();
                while scopes.last().is_some_and(|(d,_)|*d>=depth){scopes.pop();}
                let Some(mut spelling)=name(&dwarf,&unit,entry)? else {continue};
                if let Some((_,parent))=scopes.last(){spelling=format!("{parent}::{spelling}")}
                if scope{scopes.push((depth,spelling.clone()))}
                if !candidate {continue}
                if spelling==label || (qualified && spelling.replace(' ',"")==compact) ||
                    (canonical.is_some() && standard_alias(&dwarf,&unit,entry,&spelling)?==canonical) {
                    found.push((cu,entry.offset()));
                    if found.len()>128 {return Err(error(format!("too many declarations of {label:?}")))}
                }
            }
        }
        self.graphs().c_names.put(key,found.clone(),192);
        Ok(found)
    }
}

struct Lookup<'a,'b> {
    scans:&'b IndexStats,
    image:&'b Image,
    dwarf:&'b Dwarf<Reader<'a>>,
    unit:&'b Unit<Reader<'a>>,
    cu:Cu,
    deadline:Instant,
}

type MemberAt<T>=(T,u64,Option<u32>);
fn adjusted<T>(field:MemberAt<T>,offset:u64)->Result<MemberAt<T>> {
    let (ty,bits,width)=field;
    let bit_offset=offset.checked_mul(8).and_then(|v|v.checked_add(bits)).ok_or("C field offset overflow")?;
    Ok((ty,bit_offset,width))
}

fn graph_field(g:&Graph,r:usize,label:&str,depth:usize)->Result<Option<MemberAt<usize>>> {
    if depth>32{return Err(error("C field nesting limit"))}
    let Node::Aggregate{fields,bases,..}=&g.nodes[r] else {return Ok(None)};
    if let Some(f)=fields.iter().find(|f|f.name.as_deref()==Some(label)) {
        let (bits,width)=if let Some((off,n))=f.bit{(off,Some(u32::try_from(n)?))}else{(0,None)};
        return adjusted((f.ty,bits,width),f.offset).map(Some);
    }
    let mut result=None;
    for (offset,ty) in fields.iter().filter(|f|f.name.is_none()).map(|f|(f.offset,f.ty)).chain(bases.iter().copied()) {
        if let Some(field)=graph_field(g,ty,label,depth+1)? {
            if result.is_some(){return Err(error(format!("ambiguous field {label:?}")))}
            result=Some(adjusted(field,offset)?);
        }
    }
    Ok(result)
}

impl Lookup<'_,'_> {
    fn members(&self,die:Offset)->Result<Arc<Members>> {
        let key=(self.cu,die);
        if let Some(entries)=self.image.graphs().c_members.get(&key){return Ok(entries.clone())}
        let mut index=Members::default();
        let mut cursor=self.unit.entries_at_offset(die)?;
        let depth=cursor.next_dfs()?.ok_or("missing DWARF record")?.depth();
        let mut bytes=0;
        while let Some(child)=cursor.next_dfs()? {
            if child.depth()<=depth {break}
            self.scans.members.set(self.scans.members.get()+1);
            if child.depth()!=depth+1 || !matches!(child.tag(),gimli::DW_TAG_member|gimli::DW_TAG_inheritance) {continue}
            if index.layout.len()>65536 || bytes>2_000_000 || Instant::now()>=self.deadline {
                return Err(error("DWARF member index exceeded its compilation budget"));
            }
            if child.attr_value(gimli::DW_AT_external)==Some(AttributeValue::Flag(true)){continue}
            let offset=child.offset();
            index.layout.push(offset);
            if child.tag()==gimli::DW_TAG_inheritance {index.parents.push(offset);continue}
            if let Some(label)=name(self.dwarf,self.unit,child)? {
                bytes+=label.len();
                if index.direct.insert(label.clone(),offset).is_some(){
                    return Err(error(format!("ambiguous record member {label:?}")));
                }
            } else if child.attr_value(gimli::DW_AT_bit_size).is_none(){index.parents.push(offset)}
        }
        let entries=Arc::new(index);
        if entries.layout.len()*64+bytes<=256*1024 {
            self.image.graphs().c_members.put(key,entries.clone(),16);
        }
        Ok(entries)
    }

    fn field(&self,die:Offset,label:&str,depth:usize)->Result<Option<MemberAt<Offset>>> {
        if depth>24 || Instant::now()>=self.deadline {return Err(error("C field lookup exceeded its compilation budget"))}
        let parent=underlying(self.unit,die)?;
        let index=self.members(parent.offset())?;
        if let Some(&offset)=index.direct.get(label) {
            let child=self.unit.entry(offset)?;
            let ty=typedef_target(self.unit,&child)?;
            let Some(bit)=child.attr_value(gimli::DW_AT_bit_size) else {
                return adjusted((ty,0,None),value::member_offset(&child,&parent)?).map(Some)
            };
            let width=bit.udata_value().filter(|n|(1..=64).contains(n)).ok_or("unsupported bit-field width")?;
            let bits=if let Some(bits)=child.attr_value(gimli::DW_AT_data_bit_offset).and_then(|v|v.udata_value()) {
                bits
            } else {
                let high=child.attr_value(gimli::DW_AT_bit_offset).and_then(|v|v.udata_value()).ok_or("missing bit-field position")?;
                let storage=type_size(self.unit,&underlying(self.unit,ty)?,0)? as u64;
                let shift=storage.checked_mul(8).and_then(|v|v.checked_sub(high.saturating_add(width))).ok_or("invalid bit-field shift")?;
                let byte=child.attr_value(gimli::DW_AT_data_member_location).and_then(|v|v.udata_value()).unwrap_or(0);
                byte.checked_mul(8).and_then(|v|v.checked_add(shift)).ok_or("bit-field offset overflow")?
            };
            return Ok(Some((ty,bits,Some(width as u32))))
        }
        let mut result=None;
        for &offset in &index.parents {
            let child=self.unit.entry(offset)?;
            let ty=typedef_target(self.unit,&child)?;
            if let Some(field)=self.field(ty,label,depth+1)? {
                if result.is_some(){return Err(error(format!("ambiguous inherited field {label:?}")))}
                result=Some(adjusted(field,value::member_offset(&child,&parent)?)?);
            }
        }
        Ok(result)
    }

    // Do not call underlying(): it strips the qualifiers we need to check.
    // In particular a pointer *to* volatile storage is itself an ordinary
    // member, whereas a volatile pointer must never be prefetched.
    fn plain(&self,die:Offset,depth:usize,known:&mut BTreeMap<Offset,bool>)->Result<bool>{
        if let Some(&ok)=known.get(&die){return Ok(ok)}
        if depth>32 || Instant::now()>=self.deadline{return Err(error("C qualifier lookup budget exceeded"))}
        let entry=self.unit.entry(die)?;
        let plain=match entry.tag(){
            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
                | gimli::DW_TAG_base_type | gimli::DW_TAG_enumeration_type => true,
            gimli::DW_TAG_typedef | gimli::DW_TAG_restrict_type | gimli::DW_TAG_const_type
                | gimli::DW_TAG_array_type => self.plain(typedef_target(self.unit,&entry)?,depth+1,known)?,
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type
                if is_definition(&entry) => {
                let members=self.members(die)?;
                if let Some(&v)=members.batch.get(){return Ok(v)}
                let mut answer=true;
                for &offset in &members.layout {
                    let field=self.unit.entry(offset)?;
                    if !self.plain(typedef_target(self.unit,&field)?,depth+1,known)? {
                        answer=false;
                        break;
                    }
                }
                let _=members.batch.set(answer);
                answer
            }
            _ => false,
        };
        known.insert(die,plain);
        Ok(plain)
    }

    fn alignment(&self,die:Offset,depth:usize,known:&mut BTreeMap<Offset,Option<u32>>)->Result<Option<u32>> {
        if depth>32 || Instant::now()>=self.deadline{return Err(error("DWARF layout exceeded its compilation budget"))}
        if let Some(&a)=known.get(&die){return Ok(a)}
        let entry=underlying(self.unit,die)?;
        let answer=if let Some(a)=explicit_align(&entry){Some(a)}else{match entry.tag() {
            gimli::DW_TAG_pointer_type|gimli::DW_TAG_reference_type|gimli::DW_TAG_rvalue_reference_type=>Some(8),
            gimli::DW_TAG_array_type=>self.alignment(typedef_target(self.unit,&entry)?,depth+1,known)?,
            gimli::DW_TAG_base_type|gimli::DW_TAG_enumeration_type=>u32::try_from(type_size(self.unit,&entry,0)?)
                .ok().filter(|a|a.is_power_of_two() && *a<=16),
            gimli::DW_TAG_structure_type|gimli::DW_TAG_class_type|gimli::DW_TAG_union_type=>{
                let size=type_size(self.unit,&entry,0)? as u64;
                let mut align=1;
                let mut packing=size;
                let members=self.members(entry.offset())?;
                for &offset in &members.layout {
                    let member=self.unit.entry(offset)?;
                    let Some(a)=self.alignment(typedef_target(self.unit,&member)?,depth+1,known)? else{return Ok(None)};
                    let a=explicit_align(&member).unwrap_or(a);
                    if member.attr_value(gimli::DW_AT_bit_size).is_none() {
                        let Ok(pos)=value::member_offset(&member,&entry) else{return Ok(None)};
                        if !pos.is_multiple_of(a as u64) {packing|=pos}
                    }
                    align=align.max(a);
                }
                if members.layout.is_empty() && size>1 {None}
                else {Some(align.min(1<<packing.trailing_zeros().min(30)))}
            }
            _=>None,
        }};
        known.insert(die,answer);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dwarf_enumerator_file_scope_and_duplicates()->Result<()> {
        let dir=tempfile::tempdir()?;
        let root=dir.path();
        fs::write(root.join("a.cc"),r#"
            enum { conn_closed=10, bad_state=-3, conflict=5 } first;
            enum class Scoped { only_scoped=8 }; Scoped scoped;
            enum Flags : unsigned long long { high=1ULL<<63 }; Flags flags;
            namespace nested { enum { only_nested=9, conn_closed=7 } other; }
            int main(){enum { only_local=11 } state=only_local; return state;}
        "#)?;
        fs::write(root.join("b.cc"),"enum { conn_closed=10, conflict=6 } second;")?;
        let file=root.join("enums");
        assert!(std::process::Command::new("c++").current_dir(root)
            .args(["-O0","-g","-gdwarf-5","a.cc","b.cc","-o"]).arg(&file).status()?.success());
        let source=TypeSource::load_file(file.to_str().unwrap())?;
        let namespace=Namespace::default();
        let mut types=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
        assert_eq!(types.enumerator("conn_closed")?,Some(10));
        assert_eq!(types.enumerator("bad_state")?,Some(-3));
        assert_eq!(types.enumerator("high")?,Some(1i128<<63));
        assert!(types.enumerator("conflict").unwrap_err().to_string().contains("ambiguous"));
        for label in ["only_local","only_scoped","only_nested","missing"] {
            assert_eq!(types.enumerator(label)?,None,"{label}");
        }
        assert!(types.take_scan_counts().1>0);
        let mut again=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
        assert_eq!(again.enumerator("conn_closed")?,Some(10));
        assert_eq!(again.take_scan_counts().1,0);
        Ok(())
    }

    #[test]
    fn lazy_members_and_abi_layout()->Result<()> {
        let dir=tempfile::tempdir()?;
        let input=dir.path().join("types.cc");
        let file=dir.path().join("types");
        let mut text=r#"
            #include <vector>
            namespace sample {
            struct Parent { unsigned long first; };
            struct Node: Parent {
                union { unsigned id; int alias; };
                unsigned ready:5;
                const volatile Node *next;
            }; }
            typedef sample::Node Port;
            Port ports[2];
            std::vector<int> ids;
            struct __attribute__((packed,aligned(2))) Packet {char tag; unsigned id; Port *port;};
            Packet packet;
            struct Wide {
        "#.to_string();
        for n in 0..2048 {text.push_str(&format!("unsigned f{n};\n"));}
        text.push_str("} wide; int main() {return 0;}");
        fs::write(&input,text)?;
        assert!(std::process::Command::new("c++").args(["-O0","-g","-gdwarf-5"])
            .arg(input).arg("-o").arg(&file).status()?.success());
        let source=TypeSource::load_file(file.to_str().unwrap())?;
        let namespace=Namespace::default();
        let mut types=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
        assert!(types.lookup(TypeName::Typedef,"Wide")?.is_none());
        let wide=types.lookup(TypeName::Struct,"Wide")?.unwrap();
        assert!(matches!(types.shape(wide)?.0,Shape::Record{size:8192,..}));
        assert_eq!(types.take_scan_counts().2,0);
        assert_eq!(types.field(wide,"f2047")?.unwrap().bit_offset,2047*32);
        assert_eq!(types.take_scan_counts().2,2048);
        assert_eq!(types.field(wide,"f1")?.unwrap().bit_offset,32);
        assert_eq!(types.take_scan_counts().2,0);
        let mut again=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
        let reused=again.lookup(TypeName::Struct,"Wide")?.unwrap();
        assert_eq!(again.field(reused,"f42")?.unwrap().bit_offset,42*32);
        assert_eq!(again.take_scan_counts(),(1,0,0));
        assert!(types.keys.len()<8,"record fields were eagerly materialized");
        let id=types.lookup(TypeName::Typedef,"Port")?.unwrap();
        let Shape::Alias(port)=types.shape(id)?.0 else {panic!("missing typedef")};
        assert_eq!(types.lookup(TypeName::Cpp,"sample::Node")?,Some(port));
        assert_eq!(types.field(port,"first")?.unwrap().bit_offset,0);
        assert_eq!(types.field(port,"alias")?.unwrap().bit_offset,64);
        let ready=types.field(port,"ready")?.unwrap();
        assert_eq!((ready.bit_offset,ready.bit_width),(96,Some(5)));
        let next=types.field(port,"next")?.unwrap().ty;
        let Shape::Pointer(mut target)=types.shape(next)?.0 else {panic!("missing pointer")};
        let (mut c,mut v)=(false,false);
        for _ in 0..2 {
            let (Shape::Alias(child),q)=types.shape(target)? else {panic!("missing qualifiers")};
            c|=q.constant; v|=q.volatile; target=child;
        }
        assert!(c && v && target==port);
        assert_eq!(types.alignment(port)?,Some(8));
        assert!(types.initializer_names(port)?.is_none(),"inherited and anonymous fields are ambiguous");
        let vector=types.lookup(TypeName::Cpp,"std::vector<int>")?.unwrap();
        assert_eq!(types.alignment(vector)?,Some(8));
        let packet=types.lookup(TypeName::Struct,"Packet")?.unwrap();
        assert_eq!(types.alignment(packet)?,Some(2));
        assert_eq!(types.field(packet,"id")?.unwrap().bit_offset,8);
        assert_eq!(types.initializer_names(packet)?.unwrap(),["tag","id","port"]);
        Ok(())
    }

    #[test]
    fn shared_record_identity_and_forward_pointee_in_either_order()->Result<()> {
        let dir=tempfile::tempdir()?;
        let path=dir.path();
        let header="struct Queue; typedef struct Conn { struct Queue *queue; int n; } Conn;\n";
        fs::write(path.join("partial.c"),format!("{header}
            struct Envelope {{ struct Conn *conn; }} env;
            Conn first; int main(void){{return 0;}}"))?;
        fs::write(path.join("full.c"),format!("{header}struct Queue {{ int count; }}; Conn second;"))?;
        fs::write(path.join("conflict.c"),format!("{header}struct Queue {{ float count; }}; Conn third;"))?;
        let namespace=Namespace::default();
        for (n,files) in [vec!["partial.c","full.c"],vec!["full.c","partial.c"],
                vec!["partial.c","full.c","conflict.c"],vec!["conflict.c","partial.c","full.c"]].iter().enumerate() {
            let file=path.join(format!("types{n}"));
            assert!(std::process::Command::new("cc").current_dir(path).args(["-O0","-g","-gdwarf-5"])
                .args(files).arg("-o").arg(&file).status()?.success());
            let source=TypeSource::load_file(file.to_str().unwrap())?;
            for first in [true,false] {
                let mut types=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
                if files.len()>2 {
                    let err=types.lookup(TypeName::Struct,"Conn").unwrap_err().to_string();
                    assert!(err.contains("ambiguous C type") && err.contains("CU 0x"),"{err}");
                    continue;
                }
                let nested=|types:&mut CTypes<'_>|->Result<u32>{
                    let envelope=types.lookup(TypeName::Struct,"Envelope")?.unwrap();
                    let field=types.field(envelope,"conn")?.unwrap();
                    let Shape::Pointer(conn)=types.shape(field.ty)?.0 else{panic!()};
                    Ok(conn)
                };
                let before=first.then(||nested(&mut types)).transpose()?;
                let alias=types.lookup(TypeName::Typedef,"Conn")?.unwrap();
                let Shape::Alias(conn)=types.shape(alias)?.0 else{panic!()};
                assert_eq!(before.unwrap_or(nested(&mut types)?),conn);
                assert_eq!(types.lookup(TypeName::Struct,"Conn")?,Some(conn));
                let queue=types.field(conn,"queue")?.unwrap().ty;
                let Shape::Pointer(mut queue)=types.shape(queue)?.0 else{panic!()};
                if let Shape::Alias(q)=types.shape(queue)?.0 {queue=q;}
                assert_eq!(types.field(queue,"count")?.unwrap().bit_offset,0);
            }
        }
        Ok(())
    }

    #[test]
    fn equivalent_headers_and_conflicting_translation_units()->Result<()> {
        let dir=tempfile::tempdir()?;
        let first=dir.path().join("first.c");
        let second=dir.path().join("second.c");
        let file=dir.path().join("types");
        let header="struct Header {unsigned id; struct Header *next;};\n";
        fs::write(&first,format!("{header}struct Header a; struct Item{{char s;unsigned x;}} x; int main(void){{return 0;}}"))?;
        fs::write(&second,format!("{header}struct Header b; struct Item{{unsigned x;char s;}} y;"))?;
        assert!(std::process::Command::new("cc").args(["-O0","-g","-gdwarf-4"])
            .arg(first).arg(second).arg("-o").arg(&file).status()?.success());
        let source=TypeSource::load_file(file.to_str().unwrap())?;
        let namespace=Namespace::default();
        let mut types=CTypes::new(Some(&source),&namespace,Instant::now()+Duration::from_secs(5));
        let header=types.lookup(TypeName::Struct,"Header")?.unwrap();
        assert_eq!(types.field(header,"next")?.unwrap().bit_offset,64);
        // Same size, different offsets. Never bind to whichever CU came first.
        let issue=types.lookup(TypeName::Struct,"Item").unwrap_err().to_string();
        assert!(issue.contains("ambiguous C type"),"{issue}");
        Ok(())
    }
}
