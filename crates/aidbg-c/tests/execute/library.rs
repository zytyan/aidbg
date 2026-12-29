use super::*;

fn local(src:&str,expected:i32) {
    let mut host=Host::default();
    let mut defs=Definitions::default();
    let p=compile(src,&defs).unwrap_or_else(|e|panic!("{}\n{src}",e.detail(src)));
    assert!(p.functions.is_empty(),"{:?}",p.functions);
    assert_ne!(defs.storage(&p).unwrap(),Storage::Shared);
    let mut vm=bind(&mut host,p,&mut defs).unwrap();
    assert_eq!(finish(&mut vm,&mut host).unwrap_or_else(|e|panic!("{}\n{src}",e.detail(src))),expected,"{src}");
    assert!(host.reads.is_empty() && host.out.is_empty() && host.err.is_empty());
}

#[test]
fn strings_and_memory_builtins(){
    local(r#"#include <string.h>
        int main(void) {
            char s[24]="abc", z[4]={'x','y','z','w'};
            if (strlen(s)!=3 || strnlen(z,4)!=4 || strnlen(NULL,0)) return 1;
            if (strcmp("abc",s) || strncmp("ab","a",1) || strcmp("x","z")>=0) return 2;
            if (strncmp(NULL,NULL,0) || strcmp("\xff","\x7f")<=0) return 3;
            if (strchr(s,'b')!=s+1 || strrchr(s,'\0')!=s+3 || strchr(s,'q')) return 4;
            if (strstr(s,"bc")!=s+1 || strstr(s,"")!=s || strstr(s,"bb")) return 5;
            if (memchr(z,'w',4)!=z+3 || memchr(NULL,0,0)) return 6;
            *strchr(s,'a')='b';
            if (strcat(s,"-b")!=s || strrchr(s,'b')!=s+4) return 7;
            if (strcpy(s,"abcdef")!=s || strncpy(z,s,4)!=z || memcmp(z,"abcd",4)) return 8;
            if (strncpy(z,"p",4)!=z || z[0]!='p' || z[1] || z[2] || z[3]) return 9;
            __builtin_memset(z,'x',sizeof z);
            if (__builtin_memcpy(z,s,3)!=z || z[3]!='x') return 10;
            __builtin_memmove(z+1,z,3);
            return __builtin_memcmp(z,"aabc",4);
        }"#,0);
}

#[test]
fn searches_on_short_prefixes_and_volatile_data(){
    let mut h=Host{bytes:b"abc\0".to_vec(),..Host::default()};
    let src=r#"#include <string.h>
        extern char data[80];
        int main(void) {
            if (strlen(data)!=3 || strcmp("abc",data) || strcmp(data,"abc")) return 1;
            if (strchr(data,'z') || memchr(data,'c',80)!=data+2) return 2;
            return strncmp("abe",data,3)<=0;
        }"#;
    assert_eq!(run(&mut h,src).unwrap(),0);
    assert_eq!(h.reads,[(0,4),(0,4),(0,4),(0,4),(0,4),(0,3)]);
    h.reads.clear();
    h.short=true;
    assert_eq!(run(&mut h,src).unwrap(),0);
    assert!(h.reads.iter().all(|&(_,n)|n==1));
    h.short=false;
    h.reads.clear();
    assert_eq!(run(&mut h,r#"#include <string.h>
        extern volatile char data[80];
        int main(){return strlen((const char *)data);}
    "#).unwrap(),3);
    assert_eq!(h.reads,[(0,1),(1,1),(2,1),(3,1)]);
}

#[test]
fn string_reads_preserve_bounds_and_stop_at_first_match(){
    let mut h=Host::default();
    h.bytes[..8].copy_from_slice(b"abc\0xxy\0");
    assert_eq!(run(&mut h,r#"#include <string.h>
        extern char data[8];
        int main(void){return strlen(data)+strnlen(data+4,2)+(memchr(data,'y',8)==data+6);}
    "#).unwrap(),6);
    assert!(h.reads.iter().all(|(off,n)|off+n<=8));
    h.reads.clear();
    h.bytes[4095]=0;
    assert_eq!(run(&mut h,r#"#include <string.h>
        extern char data[4097];
        int main(void){return strlen(data+4095);}
    "#).unwrap(),0);
    assert_eq!(h.reads,[(4095,1)]);
    local(r#"#include <string.h>
        int main(void){ char s[1]={'b'};return strcmp(s,"a")>0 && strchr(s,'b')==s; }"#,1);
    for (body,code) in [
        ("char a[2];strcpy(a,\"abc\");","C_BOUNDS"),
        ("char a[2]=\"a\";strcat(a,\"b\");","C_BOUNDS"),
        ("char a[3];strncpy(a,\"\",4);","C_BOUNDS"),
        ("char a[4]=\"ab\";strcpy(a+1,a);","C_BOUNDS"),
        ("const char a[3]=\"a\";strcpy((char*)a,\"b\");","C_WRITE_DENIED"),
        ("char a[2]={'a','b'};return strlen(a);","C_BOUNDS"),
        ("char a[2]=\"a\";return strchr(a,'a')[2];","C_BOUNDS"),
        ("char *p; {char a[2]=\"a\";p=strchr(a,'a');} return *p;","C_BOUNDS"),
        ("char a[3]=\"a\";strcpy(data,a);","C_WRITE_DENIED"),
        ("char a[3]=\"a\";*strchr(data,'a')=*a;","C_WRITE_DENIED"),
        ("return strlen(NULL);","C_READ"),
    ] {
        let s=format!("#include <string.h>\nextern char data[8];int main(void){{{body}return 0;}}");
        let err=run(&mut h,&s).expect_err(&s);
        assert_eq!(err.code,code,"{s}");
    }
}

#[test]
fn snprintf_counts_untruncated_bytes_and_only_writes_its_buffer(){
    local(r#"#include <string.h>
        #include <stdio.h>
        int main(void){
            int i=7; char dst[6]=".....";
            int n=snprintf(dst,5,"%02d:%.*s",i++,3,"abcde");
            if(n!=6 || i!=8 || strcmp(dst,"07:a") || dst[5])return 1;
            if(snprintf(NULL,0,"%s-%d","test",42)!=7)return 2;
            if(snprintf(dst,1,"%u",15u)!=2 || *dst!=0)return 3;
            if(snprintf(dst,0,"zzz")!=3 || *dst)return 4;
            return snprintf(dst,sizeof dst,"%c%c%c",'a',0,'b')==3
                && !memcmp(dst,"a\0b\0",4) ? 0 : 5;
        }"#,0);
    for (body,code) in [
        (r#"char a[3];snprintf(a,5,"%s","abcd");"#,"C_BOUNDS"),
        (r#"char a[3];snprintf(a,3,"%n",&a);"#,"C_FORMAT"),
        (r#"const char *fmt="%d";snprintf(NULL,0,fmt,1);"#,"C_FORMAT"),
        (r#"snprintf(data,8,"%d",42);"#,"C_WRITE_DENIED"),
    ] {
        let s=format!("#include <stdio.h>\nextern char data[8];int main(void){{{body}return 0;}}");
        assert_eq!(run(&mut Host::default(),&s).unwrap_err().code,code,"{s}");
    }
}

#[test]
fn number_conversion_uses_lp64_and_c_locale(){
    local(r#"#include <stdlib.h>
        #include <ctype.h>
        #include <limits.h>
        int main(void){
            char text[]=" \v-0x2a:foo"; char *end;
            if(strtol(text,&end,0)!=-42 || end!=text+7 || *end!=':')return 1;
            if(atoi(" +123foo")!=123 || strtoul("037",NULL,0)!=31 || strtoll("z",0,36)!=35) return 2;
            if(strtoull("-1",0,10)!=UINT64_MAX || strtol("9223372036854775809",0,10)!=LONG_MAX)return 3;
            if(strtoll("-9223372036854775809",&end,10)!=LONG_MIN || *end)return 4;
            if(strtoull("18446744073709551616c",&end,10)!=UINT64_MAX || *end!='c')return 5;
            if(strtol(text,&end,2)!=0 || end!=text+4) return 6;
            if(strtol(text+7,&end,10)!=0 || end!=text+7)return 7;
            if(!isdigit('5') || isdigit('x') || !isprint(' ') || isprint(255))return 8;
            if(!isspace('\v') || isspace('0') || toupper('x')!='X' || tolower('X')!='x')return 9;
            return tolower(-1)!=-1 || !isalpha('Z') || !isxdigit('f') || !ispunct(':') || !iscntrl(0);
        }"#,0);
}

#[test]
fn bit_operations_and_network_headers(){
    local(r#"#include <arpa/inet.h>
        #include <netinet/in.h>
        int main(void){
            volatile unsigned n=0x01020304;
            volatile uint16_t w=0x1234;
            volatile uint64_t m=0x0102030405060708UL;
            if(htons(w)!=0x3412 || ntohs(htons(w))!=w || htonl(n)!=0x04030201 || ntohl(htonl(n))!=n)return 1;
            if(__builtin_bswap16(w)!=0x3412 || __builtin_bswap32(n)!=0x04030201 || __builtin_bswap64(m)!=0x0807060504030201UL)return 2;
            if((__builtin_bswap32(0x80)>>30)!=2 || (__builtin_bswap64(0xff)>>56)!=255)return 5;
            if(__builtin_popcount(n)!=5 || __builtin_popcountl(m)!=13 || __builtin_popcountll(m)!=13)return 3;
            if(__builtin_ctz(n)!=2 || __builtin_ctzl(m)!=3 || __builtin_ctzll(m)!=3)return 4;
            return __builtin_clz(n)!=7 || __builtin_clzl(m)!=7 || __builtin_clzll(m)!=7;
        }"#,0);
}

#[test]
fn absolute_values_and_libm(){
    local(r#"#include <stdlib.h>
        #include <math.h>
        int main(void) {
            volatile double x=-2.5;
            volatile float y=2.5f;
            if(abs(-9)!=9 || labs(-99L)!=99 || llabs(-44LL)!=44)return 1;
            if(fabs(x)!=2.5 || sqrt(9.0)!=3.0 || floor(x)!=-3 || ceil(x)!=-2 || round(x)!=-3)return 2;
            if(roundf(y)!=3.0f || sqrtf(16.f)!=4.f || fabsf(-y)!=2.5f)return 3;
            if(!isfinite(x) || isinf(x) || isnan(x) || !isnan(sqrt(-1.0)))return 4;
            return !isinf(INFINITY) || !isnan(NAN);
        }"#,0);
}

#[test]
fn clocks_and_cancellable_sleep_use_debugger_time(){
    local(r#"#include <time.h>
        int main(void){time_t t;struct timespec ts;
            if(time(&t)!=t || t<=0 || time(NULL)<t)return 1;
            if(clock_gettime(CLOCK_REALTIME,&ts) || ts.tv_sec<t)return 2;
            return clock_gettime(CLOCK_MONOTONIC,&ts) || ts.tv_sec<0 || ts.tv_nsec<0 || ts.tv_nsec>=1000000000;
        }"#,0);
    let src=r#"#include <time.h>
        #include <unistd.h>
        #include <aidbg.h>
        int main(void){
            unsigned n=2; struct timespec req={1,123},rem={5,0};
            if(sleep(n++) || usleep(100000) || nanosleep(&req,&rem) || aidbg_sleep_ms(7))return 1;
            return n==3 && rem.tv_sec==5 ? 0 : 2;
        }"#;
    let mut defs=Definitions::default();
    let mut h=Host::default();
    let p=compile(src,&defs).unwrap();
    assert!(!p.requires_thread());
    let mut vm=bind(&mut h,p,&mut defs).unwrap();
    for ns in [2_000_000_000,100_000_000,1_000_000_123,7_000_000]{
        let Step::Control{op:Control::Sleep,args,..}=vm.advance(&mut h,Duration::from_secs(1)).unwrap() else{panic!()};
        assert_eq!(args,[ns]);
        vm.resume(0).unwrap();
    }
    assert_eq!(finish(&mut vm,&mut h).unwrap(),0);
    for body in ["sleep(11);","usleep(10000001);","sleep(2s);",
            "aidbg_pause(one(1),5){sleep(0);}",
            "aidbg_listen(once){aidbg_breakpoint(\"f\"){usleep(1);}}",
            "aidbg_pause(all,5){nanosleep(0,0);}"] {
        let src=format!("#include <unistd.h>\n#include <time.h>\nint main(void){{{body}}}");
        assert_eq!(compile(&src,&defs).unwrap_err().code,"C_CONTROL","{src}");
    }
    let src="#include <time.h>\nint main(){struct timespec t={0,1000000000};return nanosleep(&t,0);}";
    assert_eq!(run(&mut h,src).unwrap_err().code,"C_RANGE");
}

#[test]
fn target_binding_is_per_call_with_ordinary_c_evaluation(){
    let mut defs=Definitions::default();
    let mut h=Host::default();
    let src=r#"#include <stdlib.h>
        #include <string.h>
        extern int inspect(int,int);
        extern void note(int);
        int plus(int x){return x+1;}
        int main(void){
            char text[]="37";
            int i=0;
            if(sizeof(aidbg_run_in_target(atoi(text)))!=sizeof(int))return 1;
            if(i && aidbg_run_in_target(atoi(text)))return 2;
            int r=aidbg_run_in_target(inspect(plus(i++),atoi(text)+strlen(text)));
            if(i!=1 || r!=-3)return 3;
            aidbg_run_in_target(note(aidbg_run_in_target(atoi(text))));
            return inspect(i,atoi(text));
        }"#;
    let p=compile(src,&defs).unwrap();
    assert!(p.requires_thread());
    assert_eq!(defs.storage(&p).unwrap(),Storage::Shared);
    let mut vm=bind(&mut h,p,&mut defs).unwrap();
    for (name,expected,result) in [
        ("inspect",vec![1,39],(-3i32) as u32 as u64),("atoi",vec![STACK],37),
        ("note",vec![37],0),("inspect",vec![1,37],42)
    ] {
        let Step::Call{index,values}=vm.advance(&mut h,Duration::from_secs(1)).unwrap() else{panic!()};
        assert_eq!(vm.program.functions[index].name,name);
        assert_eq!(values,expected);
        vm.resume(result).unwrap();
    }
    assert_eq!(finish(&mut vm,&mut h).unwrap(),42);
    assert_eq!(vm.stats.native_calls,4);
    local("#include <stdlib.h>\nint main(){return sizeof(aidbg_run_in_target(atoi(\"10\")));}",4);
    let p=compile("#include <stdio.h>\nint main(){return aidbg_run_in_target(puts(\"abc\"));}",&defs).unwrap();
    assert_eq!(p.functions[0].name,"puts");
}

#[test]
fn target_binding_rejects_blocks_implicit_fallback_and_debugger_operations(){
    for (body,code) in [
        (r#"return aidbg_run_in_target(1+2);"#,"C_TARGET_CALL"),
        (r#"aidbg_run_in_target {puts("x");}"#,"C_TARGET_CALL"),
        (r#"return aidbg_run_in_target(atoi("2")+1);"#,"C_TARGET_CALL"),
        (r#"return aidbg_run_in_target(atoi("2"),atoi("2"));"#,"C_TARGET_CALL"),
        (r#"return aidbg_run_in_target(aidbg_run_in_target(atoi("2")));"#,"C_TARGET_CALL"),
        (r#"return aidbg_run_in_target(aidbg_sleep_ms(0));"#,"C_TARGET_CALL"),
        (r#"return aidbg_run_in_target(printf("%d",7));"#,"C_UNSUPPORTED"),
        (r#"int (*f)(const char *)=0;return aidbg_run_in_target(f("1"));"#,"C_UNSUPPORTED"),
        (r#"aidbg_pause(all,5){aidbg_run_in_target(atoi("1"));}"#,"C_CONTROL"),
        (r#"aidbg_pause(one(1),5){aidbg_run_in_target(sleep(1));}"#,"C_CONTROL"),
    ] {
        let src=format!("#include <aidbg.h>
#include <unistd.h>
#include <stdlib.h>
int main(void){{{body}}}");
        assert_eq!(compile(&src,&Definitions::default()).unwrap_err().code,code,"{body}");
    }
    for (s,code) in [
        (r#"extern int strlen(int);int main(void){return strlen(2);}"#,"C_ABI"),
        (r#"extern int strlen(int);int main(void){return aidbg_run_in_target(strlen(2));}"#,"C_ABI"),
        (r#"extern int memcpy(int,int);int main(void){return aidbg_run_in_target(memcpy(2,3));}"#,"C_ABI"),
        (r#"#include <math.h>
int main(){return sin(0);}"#,"C_UNSUPPORTED"),
        (r#"int main(){return __builtin_alloca(4)!=0;}"#,"C_UNSUPPORTED"),
    ]{
        let err=compile(s,&Definitions::default()).unwrap_err();
        assert_eq!(err.code,code,"{err:?}");
    }
}
