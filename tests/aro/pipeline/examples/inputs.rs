use aro_pipeline::{Compiler,Result,Types};
use std::path::Path;
fn main()->Result<()> {
    let fixture=std::env::args().nth(1).unwrap();
    let mut compiler=Compiler::new(Types::from_fixture(Path::new(&fixture))?);
    for (name,src,n) in [
        ("reg",include_str!("../../breakpoint/reg.c"),0usize),
        ("one",include_str!("../../breakpoint/one.c"),1),
        ("scan",include_str!("../../breakpoint/scan.c"),343),
    ] {
        let src=src.replace("#include <aidbg.h>","typedef unsigned long uintptr_t; uintptr_t aidbg_arg(const char *);");
        let (mut p,_)=compiler.compile(&src,std::env::var_os("ARO_DUMP").is_some())?;
        p.extent=16*n;
        let mut bytes=vec![0u8;p.extent];
        for i in 0..n {
            bytes[i*16+1]=8;
            bytes[i*16+4..i*16+8].copy_from_slice(&42u32.to_le_bytes());
        }
        for seed in [1,0xffff_ffff_0000_0007] {
            let base=0x1234_5678_90ab_c000;
            let args=p.inputs.iter().map(|(k,_)|match k.as_str(){
                "packet"=>base,"seed"=>seed,"bias"=>7,"count"=>n as u64,_=>unreachable!(),
            }).collect::<Vec<_>>();
            let expected=(seed as u32)+if n==0 {7} else {42*n as u32};
            assert_eq!(p.sample(base,&mut bytes,&args)?,expected as i32);
            assert!(p.sample(base,&mut bytes,&[]).is_err());
        }
        println!("{name} inputs={:?} instructions={}",p.inputs,p.code.len());
    }
    Ok(())
}
