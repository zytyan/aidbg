use aro_pipeline::{Compiler, Fixture, Result, Types};
use std::{path::PathBuf,time::Instant};

fn report(name:&str,samples:&mut [u64]) {
    samples.sort_unstable();
    let percentile=|p:usize|samples[(p*samples.len()).div_ceil(100)-1] as f64/1000.;
    println!("{name:>20}  p50 {:9.3} us  p95 {:9.3} us",percentile(50),percentile(95));
}

fn main() -> Result<()> {
    let mut args=std::env::args_os().skip(1);
    let path=PathBuf::from(args.next().ok_or("expected live fixture path")?);
    let src=std::fs::read_to_string(args.next().ok_or("expected ports.c path")?)?;
    let opt=args.next().unwrap_or_default();
    let mut f=Fixture::start(&path)?;
    let mut storage=vec![0;f.target.size];
    let start=Instant::now();
    let types=Types::from_fixture(&path)?;
    let indexed=Instant::now();
    let mut c=Compiler::new(types);
    let init=Instant::now();
    let (prog,_)=c.compile(&src,opt=="--dump")?;
    let built=Instant::now();
    let (sum,bulk)=prog.execute(&f.target,&mut storage,true)?;
    let done=Instant::now();
    assert_eq!(sum,f.expected);
    assert_eq!(bulk.calls,1);
    assert_eq!(bulk.bytes,f.target.size);
    println!("sum={sum} instructions={} code_bytes={} extent={} bulk={bulk:?}",
             prog.code.len(),std::mem::size_of_val(&prog.code[..]),prog.extent);
    if opt=="--once" || opt=="--dump" { return Ok(()); }
    println!("first: DWARF {:?}, compiler init {:?}, compile {:?}, execute {:?}, total {:?}",
             indexed-start,init-indexed,built-init,done-built,done-start);

    let volatile_src=src.replacen("extern Port","extern volatile Port",1);
    let (volatile,_)=c.compile(&volatile_src,false)?;
    let (v,scalar)=prog.execute(&f.target,&mut storage,false)?;
    assert_eq!(v,sum);
    assert_eq!(scalar.calls,scalar.logical);
    assert_eq!(scalar.logical,bulk.logical);
    assert_eq!(volatile.execute(&f.target,&mut storage,true)?,(sum,scalar));
    println!("scalar and volatile: {scalar:?}");

    // Change both source and control flow. Only the two initialized ports
    // qualify here. Neither addresses nor the oracle are baked into bytecode.
    let shorter=src.replace("i < COUNT","i < 2u").replace("sum = 0","sum = 7");
    let (small,_)=c.compile(&shorter,false)?;
    let (check,counts)=small.execute(&f.target,&mut storage,true)?;
    assert_eq!((check,counts.logical),(7+37+42,4));

    const WARM:usize=50;
    const N:usize=1000;
    let mut metrics:[Vec<u64>;9]=std::array::from_fn(|_|Vec::with_capacity(N));
    for i in 0..WARM+N {
        // Full recompilation each time. No cached AST, CLIF, program or target bytes.
        let begin=Instant::now();
        let (fresh,stages)=c.compile(std::hint::black_box(&src),false)?;
        let compiled=Instant::now();
        let got=fresh.execute(&f.target,&mut storage,true)?;
        let after=Instant::now();
        assert_eq!(got,(sum,bulk));
        if i>=WARM {
            for (slot,t) in metrics.iter_mut().zip(stages) {slot.push(t);}
            metrics[4].push((compiled-begin).as_nanos() as u64);
            metrics[5].push((after-compiled).as_nanos() as u64);
            metrics[6].push((after-begin).as_nanos() as u64);
        }
        // Same normal bytecode with prefetch disabled, and a separate script
        // where the volatile qualifier alone forces individual reads.
        for j in [i%2,1-i%2] {
            let p=if j==0 {&prog} else {&volatile};
            let start=Instant::now();
            let result=p.execute(&f.target,&mut storage,j==1)?;
            let ns=start.elapsed().as_nanos() as u64;
            assert_eq!(result,(sum,scalar));
            if i>=WARM {metrics[7+j].push(ns);}
        }
    }
    println!("{WARM} warmups, {N} measured runs");
    for (name,m) in ["Aro + bridge","CLIF builder","CLIF optimize","bytecode emit",
                     "compile total","execute bulk","compile + execute","execute scalar",
                     "execute volatile"].into_iter().zip(&mut metrics) {
        report(name,m);
    }
    f.change()?;
    let (changed,stats)=prog.execute(&f.target,&mut storage,true)?;
    assert_eq!((changed,stats),(f.expected,bulk));
    println!("same bytecode after mutation: {sum} -> {changed}, {} fresh read",stats.calls);
    Ok(())
}
