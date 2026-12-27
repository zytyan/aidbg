// Single-thread fixture. Time the interval between the debugger observing
// a software trap and the first successful resume (normally single step).
thread_local! {
    static HITS: std::cell::RefCell<(Option<(i32, Instant)>, Vec<u64>)> =
        std::cell::RefCell::new((None,Vec::with_capacity(256)));
}
pub fn take_samples() -> Vec<u64> {
    HITS.with(|v|v.replace((None,Vec::with_capacity(256))).1)
}
fn observe(stop:Stop, tid:i32, state:&str) {
    HITS.with(|v|{
        let mut hits=v.borrow_mut();
        match state {
            "stopped" if matches!(stop,Stop::Software{..})=>hits.0=Some((tid,Instant::now())),
            "resumed" if hits.0.is_some_and(|p|p.0==tid)=>{
                let (_,start)=hits.0.take().unwrap();
                hits.1.push(start.elapsed().as_nanos() as u64);
            }
            _=>{}
        }
    })
}
