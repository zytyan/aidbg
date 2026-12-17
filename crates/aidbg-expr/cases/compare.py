"""Differential smoke test through the public MCP transport and a disposable inferior."""
from pathlib import Path
import json, os, re, subprocess, sys, tempfile
from history import probe
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tests'))
from session import Client, RUN_TO, logs, wait_for_socket
BIN=Path(os.environ.get('AIDBG_BIN',ROOT/'target/debug')).resolve()

def evaluate(client,cmd,allow=False):
    if allow:
        src='console.log(dbg.thread(dbg.pid).evalAllowTargetCalls('+json.dumps(cmd[2:])+').text);'
        reply=client.tool('script_run',src=src,result_wait_ms=5000,error=True)
        if logs(reply):return logs(reply)[0][0]
        return 'ERROR '+str(reply.get('error') or reply['output'] or reply['result'])
    row=client.tool('gdb',command=cmd,error=True)
    if row.get('error') or row.get('target_error'):return 'ERROR '+str(row.get('error') or row.get('target_error'))
    text='\n'.join(r['value']['text'] for r in row['output'] if r['value']['kind']=='fmt')
    return re.sub('^Error: ','ERROR ',text)
def cases(client,lang):
    failures=[]
    for row in (HERE/(lang+'.tsv')).read_text().splitlines()[1:]:
        ident,mode,cmd,expected=row.split('\t')
        before=evaluate(client,'p visits')
        result=evaluate(client,cmd,mode=='allow')
        after=evaluate(client,'p visits')
        text=' '.join(result.split())
        if cmd.startswith(('ptype ','whatis ')) and not text.startswith('ERROR'):text='type = '+text
        if ident=='C11' and text=='0x0':
            assert evaluate(client,"whatis "+cmd[2:])=="void *"
            text="(void *) "+text
        if mode=='deny':expected='ERROR .*target calls are disabled.*'
        if lang=='cpp' and mode=='allow':
            expected='ERROR .*(?:unsupported target call|target calls are disabled).*'
        ok=re.fullmatch(expected,text) and int(after)-int(before)==int(lang=='c' and mode=='allow')
        if not ok:failures.append(ident)
        print(ident,'ok' if ok else 'FAIL',before,after,cmd,'=>',text[:340],flush=True)
    return failures
def contracts(client):
    baseline=evaluate(client,"p visits")
    for cmd in ["set *$st = 0x1234","set {int}$p = 2","set {unsigned int}($p+4) = 0x1001","p counted()", "find/w &visits,+4,counted()", "find/w &visits,+0,counted()",
                "x/4wx counted()", 'printf "%d", counted()', 'printf "%n", &visits', 'p visits++',
                'set $a = counted()', 'set $pc=0', 'set *c=0', 'p 1 && counted()']:
        text=evaluate(client,cmd)
        assert text.startswith("ERROR"), (cmd,text)
        assert evaluate(client,"p visits")==baseline
    assert evaluate(client,"p 0 && counted()")=="0"
    assert evaluate(client,"p 1 ? 12 : counted()")=="12"
    assert evaluate(client,"set $p = &first; p $p->rbytes")=="9"
    assert "unknown binding" in evaluate(client,"p $p")
    assert evaluate(client,"set $m=(unsigned int)0xffffffff; p ~$m")=="0"
    assert evaluate(client,"set $i = 1; p conns[$i]->rbytes")=="9"
    assert evaluate(client,"p visits")==baseline
    for bad in ['t.eval("counted()")','t.evalAllowTargetCalls("counted()+4")','t.evalAllowTargetCalls("counted(visits++)")',
                'await fmt.gdb("p counted()")','await fmt.gdb(\'printf "%n", &visits\')']:
        result=client.script('const t = dbg.thread(dbg.pid); '+bad+';',invalid=True)
        assert 'EXPRESSION' in str(result),result
    def test(src,expected):
        result=client.script('const t = dbg.thread(dbg.pid);\n'+src,result_wait_ms=5000)
        assert logs(result)==expected,(src,result)
    test("""
const vars = {i:1};
await fmt.gdb("set $p = conns[$i]; set $bytes = $p->rbytes",vars);
console.log(vars.bytes,vars.p.$read()!==0n);
console.log(String(t.eval("$p->rcurr - $p->rbuf", {locals:vars}).value));
await fmt.gdb("set $p = $p->next",vars);
console.log(vars.p.$read()===0n);
""",[[9,True],["3"],[True]])
    test("""
const peer=m.fromDwarf("conn").at(t.eval("&first").value as bigint);
const vars={peer};
const text=await fmt.gdb("p $peer.rbytes; set $p = &$peer; p $p->rbytes",vars);
console.log(text,vars.p.$read()===peer.$address());
""",[["9\n9",True]])
    test("""
const vars={i:0};
try {await fmt.gdb("set $i=1; set $i=conns[2]->state; set $i=2",vars)} catch {console.log(vars.i)}
try {await fmt.gdb("set $i=4; set "+"$pc=1",vars)} catch {console.log(vars.i)}
const bad=m.i32().at(1n);
console.log(t.eval("0 && $bad",{locals:{bad}}).value);
""",[[1],[1],[0]])
    test("""
const dyn="counted"+"()";
for(const expr of [dyn,"visits++","1 && counted()"]) {
    try {t.eval(expr)} catch {console.log("blocked")}
}
const text=await fmt.gdb('printf "fd=%d; bytes=%d", fd, c->rbytes');
console.log(text);
""",[["blocked"]]*3+[["fd=1; bytes=9"]])
    assert evaluate(client,"p visits")==baseline
    test("""
const addr=t.eval("&first").value as bigint;
const pair=m.struct({state:m.i32(), bytes:m.i32()}).at(addr);
const ints=m.array(m.i32(),2).at(addr);
const vars={pair,ints};
console.log(t.eval("$pair.bytes + $ints[0]",{locals:vars}).value);
console.log(String(t.eval("sizeof($ints)",{locals:vars}).value));
await fmt.gdb("set $p = &$pair",vars);
console.log(t.eval("$p->bytes",{locals:vars}).value);
""",[[10],["8"],[9]])
    test("""
const a={i:0};
let called=0;
const bad:any={get i(){called++;return 1}};
try {await fmt.gdb("p $i",bad)} catch {console.log(called)}
const frozen=(Object as any).freeze({i:1});
try {await fmt.gdb("set $i=3",frozen)} catch {console.log(frozen.i)}
console.log(await fmt.gdb("p $i",{i:4}));
const expr="counted()";
try {t.evalAllowTargetCalls(expr,{frame:1})} catch {console.log("blocked")}
""",[[0],[1],["4"],["blocked"]])
    print("MCP binding and permission checks passed",flush=True)

def history(client):
    before=evaluate(client,"p visits")
    results=[]
    for row in (HERE/'observed.tsv').read_text().splitlines()[1:]:
        ident,entry,_,_,_,text=row.split('\t')
        cmd=probe(entry,text)
        prefix='set $i=1; set $p=&first; ' if '$i' in cmd or '$p' in cmd else ''
        result=evaluate(client,prefix+cmd)
        results.append((ident,' '.join(result.split())[:32768]))
    assert evaluate(client,"p visits")==before
    return results

def main():
    failures=[]
    with tempfile.TemporaryDirectory(prefix='aidbg-compare-') as tmp:
        socket=tmp+'/session.sock'
        server=subprocess.Popen([BIN/'aidbg-server','--socket',socket,'--listen','127.0.0.1:0','--state-dir',tmp])
        try:
            wait_for_socket(server,socket)
            for lang,compiler,ext in [('c','gcc','c'),('cpp','g++','cc')]:
                if os.environ.get("ONLY") not in (None,lang):continue
                exe=tmp+'/'+lang
                subprocess.run([compiler,'-std=c++17' if lang=='cpp' else '-std=c11','-g','-O0','-fno-omit-frame-pointer','-no-pie',*(['-fkeep-inline-functions'] if lang=='cpp' else []),HERE/('fixture.'+ext),'-o',exe],check=True)
                client=Client(BIN/'aidbg',socket,'integration-'+os.urandom(16).hex())
                try:
                    pid=client.tool("run",pause=True,path=exe,arg=[])["result"]["pid"]
                    addr=next(r.split()[0] for r in subprocess.check_output(['nm',exe],text=True).splitlines() if r.endswith(' expr_stop_case'))
                    client.script(RUN_TO+f'await runTo(0x{addr}n);',result_wait_ms=6000)
                    print('visits',evaluate(client,'p visits'),flush=True)
                    failures.extend(cases(client,lang))
                    if lang=='c':contracts(client)
                    else:
                        for expr in ['lab::proxy ? 1 : 2','lab::proxy && 0','(*$q)->code']:
                            text=evaluate(client,'set $q=&lab::proxy; p '+expr)
                            assert "target calls are disabled" in text,(expr,text)
                        assert 'no member' in evaluate(client,'set $q=&lab::proxy; p $q->code')
                        assert evaluate(client,"p visits")=="0"

                    if lang=='c' and os.environ.get('AIDBG_HISTORY'):
                        rows=history(client)
                        Path(os.environ['AIDBG_HISTORY']).write_text(''.join(f'{k}\t{v}\n' for k,v in rows))
                finally:
                    client.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
    assert not failures, failures
if __name__=='__main__':main()
