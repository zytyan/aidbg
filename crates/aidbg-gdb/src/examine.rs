use crate::{Error, GdbHost, Result};
use aidbg_model::VAddr;
fn hex(n: u64) -> String {
    VAddr(n).to_string()
}
fn error(s: &str) -> Error {
    Error::Backend(s.into())
}
fn overflow() -> Error {
    error("address out of range")
}
pub fn integer(s: &str) -> Result<u64> {
    let n = VAddr::parse_hex_or_dec(s.strip_prefix('-').unwrap_or(s))
        .map_err(|_| error("invalid integer"))?
        .0;
    if s.starts_with('-') {
        if n > 1 << 63 {
            return Err(overflow());
        }
        Ok(n.wrapping_neg())
    } else {
        Ok(n)
    }
}
pub(crate) fn number(
    h: &mut (impl GdbHost + ?Sized),
    n: u64,
    f: char,
    size: usize,
) -> Result<String> {
    let shift = 64 - size * 8;
    Ok(match f {
        'd' => (((n << shift) as i64) >> shift).to_string(),
        'u' => n.to_string(),
        'o' => format!("0o{n:o}"),
        't' => format!("0b{n:b}"),
        'c' => format!("{:?}", char::from(n as u8).to_string()),
        'a' => format!("{} <{}>", hex(n), h.describe_symbol(VAddr(n))?),
        'f' if size == 4 => f32::from_bits(n as u32).to_string(),
        'f' if size == 8 => f64::from_bits(n).to_string(),
        'f' => return Err(error("float requires w or g")),
        _ => hex(n),
    })
}
pub(crate) fn examine(
    h: &mut (impl GdbHost + ?Sized),
    at: VAddr,
    count: i32,
    f: char,
    u: char,
) -> Result<(String, VAddr)> {
    let n = count.unsigned_abs();
    if n == 0 || n > 65536 || (count < 0 && matches!(f, 'i' | 's')) {
        return Err(error("invalid examine count"));
    }
    if f == 'i' {
        return crate::disassembly::render(h.view()?,at, Some(n), None, None);
    }
    let mut lines = Vec::new();
    if f == 's' {
        let mut pos = at;
        let mut window = Vec::new();
        let mut offset = 0usize;
        for _ in 0..n {
            let tail=&window[offset..];
            let len=match memchr::memchr(0,tail) {
                Some(len)=>len,
                None=>{
                    // A string can straddle two reads. Keep the per-string
                    // limit even when the next 4 KiB window overlaps it.
                    window=h.view()?.read_prefix(pos,4096)?;
                    offset=0;
                    memchr::memchr(0,&window).ok_or_else(||error("unterminated or unreadable string"))?
                }
            };
            let bytes=&window[offset..offset+len];
            offset+=len+1;
            lines.push(format!(
                "{}: {:?}",
                pos,
                String::from_utf8_lossy(bytes)
            ));
            h.automatic("_",pos.0,1);
            pos = pos.checked_add(len as u64 + 1).ok_or_else(overflow)?;
            if pos.0 - at.0 > 65536 {
                return Err(error("string display exceeds 64 KiB"));
            }
        }
        return Ok((lines.join("\n"), pos));
    }
    let size = match u {
        'b' => 1,
        'h' => 2,
        'g' => 8,
        _ => 4,
    };
    let len = n as usize * size;
    let next = at
        .checked_add_signed(i64::from(count) * size as i64)
        .ok_or_else(overflow)?;
    let start = at.min(next);
    let mut bytes = vec![0; len];
    h.view()?.read_into(start, &mut bytes)?;
    for (i, b) in bytes.chunks_exact(size).enumerate() {
        let mut buf = [0; 8];
        buf[..size].copy_from_slice(b);
        lines.push(format!(
            "{}: {}",
            hex(start.0 + (i * size) as u64),
            number(h, u64::from_le_bytes(buf), f, size)?
        ));
    }
    let mut raw = [0u8; 8];
    raw[..size].copy_from_slice(&bytes[len-size..]);
    h.automatic("_", start.0 + (len - size) as u64, size);
    h.automatic("__", u64::from_le_bytes(raw), size);
    Ok((lines.join("\n"), next))
}
