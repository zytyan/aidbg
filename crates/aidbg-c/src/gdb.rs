//! Parse the literal once per compiler pass, never on a stopped thread.
//! Aro sees just the value operands. The checker and the VM keep their
//! existing metadata and stop-dependent operations in command order.
use crate::{Control,Error,Result};

pub(crate) enum Command<'a> {
    Control(Control),
    Print { expr:&'a str, format:char },
    Printf(&'a str),
    Examine { expr:&'a str, count:u32, width:u8, format:char },
    Frame(u32),
}

fn words(s:&str)->(&str,&str) {
    s.split_once(char::is_whitespace).map_or((s,""),|(head,tail)|(head,tail.trim_start()))
}

pub(crate) fn commands(text:&str,pos:u32)->Result<Vec<Command<'_>>> {
    let bad=|msg:&str|Error::new("C_GDB",pos,msg);
    if text.len()>1024 || text.contains('\0') {
        return Err(bad("Use a literal query of up to 1024 bytes without embedded NULs."));
    }
    let parts=aidbg_expr::split_commands(text).map_err(|e|bad(&e))?;
    if parts.is_empty() || parts.len()>16 {
        return Err(bad("Use 1 to 16 queries, e.g. aidbg_gdb(\"ptype Packet; p packet.length\")."));
    }
    let mut ops=vec![];
    for part in parts {
        let (cmd,mut arg)=words(part);
        let (verb,mut fmt)=cmd.split_at(cmd.find('/').unwrap_or(cmd.len()));
        if matches!(verb,"p"|"print"|"x") {
            if fmt.is_empty() && arg.starts_with('/') {(fmt,arg)=words(arg);}
            if arg.is_empty(){return Err(bad("Supply a read-only expression, e.g. p item->id."))}
            if verb=="x" {
                let spec=fmt.strip_prefix('/').unwrap_or("xw").parse::<aidbg_expr::ExamineSpec>().map_err(|e|bad(&e))?;
                let count=spec.count.unwrap_or(1);
                let format=spec.format.unwrap_or('x');
                if format=='s' && count==1 && matches!(spec.unit,None|Some('b')) {
                    ops.push(Command::Print{expr:arg,format});
                }else{
                    if !(1..=64).contains(&count) || !matches!(format,'x'|'u'|'d'|'o') {
                        return Err(bad("Use x/s name or x/1gx address with 1..64 values, x/u/d/o formats and b/h/w/g units. Use the gdb tool for disassembly. In a watchpoint use aidbg_watch_info()->pc."));
                    }
                    let width=match spec.unit{Some('b')=>1,Some('h')=>2,Some('g')=>8,_=>4};
                    ops.push(Command::Examine{expr:arg,count:count as u32,width,format});
                }
                continue
            }
            let format=match fmt {
                "" if matches!(arg,"$pc"|"$sp"|"$rip"|"$rsp")=>'x',
                ""=>' ', "/x"|"/a"=>'x', "/u"=>'u', "/d"=>'d', "/o"=>'o', "/s"=>'s',
                _=>return Err(bad("Use p EXPR, p/x, p/u, p/d, p/o, p/a or x/s.")),
            };
            ops.push(Command::Print{expr:arg,format});
            continue
        }
        match cmd {
            "printf"=>{
                if !arg.starts_with('"'){return Err(bad("Use a literal format, e.g. printf \"id=%u\", item->id."))}
                ops.push(Command::Printf(arg));
                continue
            }
            "frame"|"f"=>{
                let index=arg.parse::<u32>().ok().filter(|n|*n<64)
                    .ok_or_else(||bad("Use a frame number in 0..63, e.g. aidbg_gdb(\"frame 1; p caller_key\")."))?;
                ops.push(Command::Frame(index));
                continue
            }
            "python"|"pi"|"py"=>return Err(bad("Use a C loop in main and print its local results with aidbg_gdb(\"p count; p sum\"). Python is unavailable.")),
            "set"|"call"|"continue"|"c"|"run"|"r"=>return Err(bad("aidbg_gdb only reads values. Use a C expression for computation or leave the event block to resume.")),
            _=>{}
        }
        let words=part.split_whitespace().collect::<Vec<_>>();
        let op=match words.as_slice(){
            ["info"|"i","threads"]=>Control::ShowThreads,
            ["info"|"i","signal"|"signals"]=>Control::ShowSignals(None),
            ["info"|"i","signal"|"signals",name]=>Control::ShowSignals(Some((*name).into())),
            ["info"|"i",what @ ("args"|"locals")]=>Control::ShowVariables{arguments:*what=="args"},
            ["info"|"i","registers"|"reg"|"r",names @ ..]=>Control::ShowRegisters(names.iter().map(|s|(*s).to_owned()).collect()),
            ["bt"|"backtrace",rest @ ..]=>{
                let count=match rest{[]=>Some(16),[n]=>n.parse().ok(),_=>None};
                Control::ShowTrace(count.filter(|v|(1..=64).contains(v)).ok_or_else(||bad("Use aidbg_gdb(\"bt 8\") or aidbg_bt(8) with 1..64 frames."))?)
            }
            _=>{
                if let Some(Command::Control(Control::Gdb(batch)))=ops.last_mut(){
                    batch.push(';');
                    batch.push_str(part);
                    continue
                }
                Control::Gdb(part.into())
            }
        };
        ops.push(Command::Control(op));
    }
    Ok(ops)
}
