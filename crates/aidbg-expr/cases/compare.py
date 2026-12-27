"""Differential smoke test through the public MCP transport and a disposable inferior."""
from pathlib import Path
import json, os, re, subprocess, sys, tempfile
from history import probe
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tests'))
from session import Client, await_state, web_call, wait_for_socket
BIN=Path(os.environ.get('AIDBG_BIN',ROOT/'target/debug')).resolve()

def evaluate(client,cmd,allow=False):
    if allow: cmd='call '+cmd[2:]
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
    assert evaluate(client,"p $p->rbytes")=="9"
    assert evaluate(client,"set variable $limit=3; set var $i=0")==""
    assert evaluate(client,"# skip ' ; p counted()\np $limit; # skip ; p visits")=="3"
    assert "$" in evaluate(client,"show values")
    assert evaluate(client,"set pagination off; set confirm off; set may-call-functions off")==""
    assert evaluate(client,"set may-call-functions on").startswith("ERROR")
    assert "$limit = 3" in evaluate(client,"show convenience")
    from command_cases import verify_commands
    verify_commands(lambda cmd: evaluate(client,cmd))
    assert evaluate(client,"p $i")=="3"
    assert evaluate(client,'echo bytes=; output first.rbytes; printf " state=%d", first.state')=="bytes=9 state=1"
    assert evaluate(client,"p 23; p 45; p $$ + $")=="23\n45\n68"
    assert evaluate(client,"p")=="68"
    assert evaluate(client,"p &first; p $->rbytes").splitlines()[-1]=="9"
    assert evaluate(client,"p first; p $").splitlines()[0]==evaluate(client,"p $")
    assert evaluate(client,"x/2ub storage; p $__; p $_ == &storage[1]").splitlines()[-2:]==["101","1"]
    assert evaluate(client,"find/b &storage, +9, 114; p $numfound; p $_ == &storage[2]").splitlines()[-2:]==["1","1"]
    assert evaluate(client,"set $i=0; while 1; set $i=$i+1; if $i==1; loop_continue; end; if $i==3; loop_break; end; p $i; end")=="2"
    assert evaluate(client,"if 0; p *conns[2]; else; output 7; end")=="7"
    for cmd in ["if 0; continue; end", "while 0; si; end", "if 1; else; else; end",
                "if 0; p counted(); end", "while counted(); end", "while 1", "end",
                "if 0; bt nonsense; end", "while 0; thread apply all x/zz; end",
                "thread apply all set $j=0", "thread apply all p counted()", "info args [",
                "set variable $pc=0", "loop_break", "loop_continue", "if 1; b main; end", "set $i+=counted()", "set $pc++", "set $i->state++"]:
        value=evaluate(client,"set $i=123; "+cmd)
        assert value.startswith("ERROR"),(cmd,value)
        assert evaluate(client,"p $i")=="3"
    assert "budget" in evaluate(client,"while 1; end")
    assert evaluate(client,"p visits")==baseline
    assert evaluate(client,"set $m=(unsigned int)0xffffffff; p ~$m")=="0"
    assert evaluate(client,"set $i = 1; p conns[$i]->rbytes")=="9"
    assert evaluate(client,"p visits")==baseline
    assert evaluate(client,"set $p=conns[$i]; set $bytes=$p->rbytes; p $bytes")=="9"
    assert evaluate(client,"p $p->rcurr - $p->rbuf")=="3"
    assert evaluate(client,"set $p=$p->next; p $p==0")=="1"
    assert evaluate(client,"p visits")==baseline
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
                client=Client(BIN/'aidbg',socket,'integration-'+os.urandom(16).hex(),web=True)
                try:
                    pid=client.tool("run",pause=True,path=exe,arg=[])["result"]["pid"]
                    addr=next(r.split()[0] for r in subprocess.check_output(['nm',exe],text=True).splitlines() if r.endswith(' expr_stop_case'))
                    web_call(client,"gdb",command=f"tbreak *0x{addr}; continue")
                    await_state(client,lambda s:pid in s["paused_threads"])
                    assert evaluate(client,"p 41; p $1")=="41\n41"
                    assert "no such history entry" in evaluate(client,"p $99")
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
                    client.gdb("detach")
                finally:
                    client.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
    assert not failures, failures
if __name__=='__main__':main()
