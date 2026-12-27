use crate::{Result,Target};
use std::{io::{BufRead, BufReader, Write},path::Path,process::{Child,ChildStdout,Command,Stdio}};

pub struct Fixture {
    child:Child,
    output:BufReader<ChildStdout>,
    pub target:Target,
    pub expected:u64,
}

impl Fixture {
    pub fn start(path:&Path) -> Result<Self> {
        let mut child=Command::new(path).arg("--live").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let output=BufReader::new(child.stdout.take().unwrap());
        let target=Target{pid:child.id().try_into()?,base:0,size:0};
        let mut f=Self{child,output,target,expected:0};
        let mut line=String::new();
        f.output.read_line(&mut line)?;
        let mut parts=line.split_ascii_whitespace();
        f.target.base=u64::from_str_radix(parts.next().ok_or("address")?.trim_start_matches("0x"),16)?;
        f.target.size=parts.next().ok_or("extent")?.parse()?;
        f.expected=parts.next().ok_or("oracle")?.parse()?;
        Ok(f)
    }
    pub fn change(&mut self) -> Result<()> {
        self.child.stdin.as_mut().unwrap().write_all(b"+")?;
        let mut line=String::new();
        self.output.read_line(&mut line)?;
        let next=line.trim().parse()?;
        assert_eq!(self.expected+1,next);
        self.expected=next;
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _=self.child.wait();
    }
}
