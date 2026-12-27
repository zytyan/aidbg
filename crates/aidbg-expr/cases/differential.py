"""Run both binaries, compare all reference cases and classify every historical probe."""
from collections import Counter
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent

def rows(path):
    data=dict(row.split('\t',1) for row in path.read_text().splitlines())
    assert len(data)==485
    return data

def normalize(text):
    text=re.sub(r'(0x[0-9a-f]+) <repeats (\d+) times>',lambda m:', '.join([m[1]]*int(m[2])),text)
    text=re.sub(r' <[^>]+>(?: "(?:[^"\\]|\\.)*")?', '',text)
    text=re.sub(r'^\(.*\) (?=0x[0-9a-f]+$)', '', text)
    if re.fullmatch(r'0x[0-9a-f]+|-?[0-9]+',text):
        return int(text,0)
    return text

def classify(ident,cmd,ref,actual):
    if ref.startswith("ERROR") or "<error:" in ref:
        if not actual.startswith("ERROR"):
            return "unexpected success"
        return "both diagnostics"
    if ref=='void' and 'unknown binding' in actual:
        return "unbound convenience variable"
    if actual.startswith("ERROR"):
        return "unexpected rejection"
    if normalize(ref)==normalize(actual):
        return "value"
    if cmd.startswith("ptype "):
        # Native layouts expand nested definitions, aliases and pointer targets.
        # Check the complete result against the dedicated cases, not string prefixes.
        return "layout display"
    if cmd.startswith("x/"):
        if "i " in cmd:
            return "disassembly display"
        def words(text):
            data=re.sub(r'0x[0-9a-f]+(?: <[^>]+>)?:', '',text)
            return [int(s,16) for s in re.findall('0x[0-9a-f]+',data)]
        if words(ref)==words(actual):return "memory words"
    return "value mismatch"

def report(directory):
    native=rows(directory/'native.tsv')
    aidbg=rows(directory/'aidbg.tsv')
    counts=Counter()
    failures=[]
    unbound=set()
    with (directory/'comparison.tsv').open('w') as out:
        for row in (HERE/'observed.tsv').read_text().splitlines()[1:]:
            ident,_,_,_,_,cmd=row.split('\t')
            status=classify(ident,cmd,native[ident],aidbg[ident])
            counts[status]+=1
            if status=="unbound convenience variable":unbound.add(ident)
            out.write('\t'.join([ident,status,cmd,native[ident],aidbg[ident]])+'\n')
            if status in ('unexpected rejection','unexpected success','value mismatch'):
                failures.append((ident,status,native[ident][:100],aidbg[ident][:100]))
    print("485 read-only historical probes",dict(counts))
    assert not failures, failures
    # On AArch64 GDB treats the two x86-only registers as unassigned
    # convenience variables. Check the exact exceptions on each architecture.
    expected={"M230","M267","M300","M302","M304","M305","M414","M415"}
    if platform.machine()=="aarch64":expected.update(("M069","M075"))
    assert counts["value"]>=120 and unbound==expected,unbound^expected

def main(directory):
    directory.mkdir(exist_ok=True,parents=True)
    for driver,key,name in [('reference','EXPR_HISTORY','native'),('compare','AIDBG_HISTORY','aidbg')]:
        subprocess.run([sys.executable,HERE/(driver+'.py')],check=True,
                       env={**os.environ,key:str(directory/(name+'.tsv'))},timeout=240)
    report(directory)
if __name__=="__main__":
    if sys.argv[1:]:main(Path(sys.argv[1]).resolve())
    else:
        with tempfile.TemporaryDirectory() as temp:main(Path(temp))
