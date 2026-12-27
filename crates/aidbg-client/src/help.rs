pub const QUICK_START:&str=include_str!("../../../docs/quick-start-summary.md");
pub const C_GUIDE:&str=include_str!("../../../docs/extended-c.md");
const GUIDE:&str=include_str!("../../../docs/quick-start.md");
const CORE:&str=include_str!("../../../docs/core-workflow.md");

pub fn sections()->[&'static str;4] {["guide","c","core_dump","all"]}
pub fn section_index()->String{
    r#"Use docs({}) for Quick Start, docs({section:"guide"}) for worked examples, docs({section:"c"}) for the C reference, docs({section:"core_dump"}) for cores or docs({section:"all"}) for everything."#.into()
}
pub fn section(name:&str)->Option<String>{
    Some(match name {
        "guide"=>GUIDE.into(),
        "c"=>C_GUIDE.into(),
        "core_dump"=>CORE.into(),
        "all"=>[QUICK_START,GUIDE,C_GUIDE,CORE].join("\n\n"),
        _=>return None,
    })
}
