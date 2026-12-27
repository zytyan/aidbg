//! Opt-in Aro experiment, driven by tests/aro/run.py. No live process or FFI.
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

// Single fixture CU. Index names and DIE offsets, not layouts or field graphs.
struct Provider<'a> {
    image: &'a offline::DwarfImage,
    dwarf: &'a Dwarf<Reader<'a>>,
    unit: &'a Unit<Reader<'a>>,
    index: BTreeMap<String, Vec<Offset>>,
}

#[derive(Debug, Default)]
struct Run {
    ir: String,
    diagnostics: String,
    queries: Vec<String>,
    fallback: Vec<(String, usize)>,
    success: bool,
    members_examined: usize,
}

impl<'a> Provider<'a> {
    fn index(&mut self) -> Result<()> {
        let mut entries = self.unit.entries();
        let mut scopes = Vec::<(_, String)>::new();
        while let Some(entry) = entries.next_dfs()? {
            while scopes.last().is_some_and(|(depth, _)| *depth >= entry.depth()) {
                scopes.pop();
            }
            let kind = match entry.tag() {
                gimli::DW_TAG_namespace => "namespace",
                gimli::DW_TAG_typedef => "typedef",
                gimli::DW_TAG_union_type => "union",
                gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => "struct",
                _ => continue,
            };
            let Some(raw) = name(self.dwarf, self.unit, entry)? else {
                continue;
            };
            let full = scopes
                .last()
                .map_or_else(|| raw.clone(), |(_, parent)| format!("{parent}::{raw}"));
            if kind != "typedef" {
                scopes.push((entry.depth(), full.clone()));
            }
            if kind == "namespace" || !is_definition(entry) {
                continue;
            }
            let key = if full.contains("::") {
                format!(
                    "cpp {}",
                    crate::cpp_names::standard_type_alias(&full).unwrap_or(full)
                )
            } else {
                format!("{kind} {full}")
            };
            self.index.entry(key).or_default().push(entry.offset());
        }
        Ok(())
    }

    fn id(&self, offset: Offset) -> Result<usize> {
        Ok(underlying(self.unit, offset)?.offset().0)
    }

    fn answer(&self, q: &str, run: &mut Run) -> Result<String> {
        let unit = self.unit;
        let dwarf = self.dwarf;
        if let Some(key) = q.strip_prefix("name ") {
            let Some(matches) = self.index.get(key) else {
                return Ok("-".into());
            };
            let [offset] = matches.as_slice() else {
                return Err(error(format!("ambiguous {key}")));
            };
            return Ok(self.id(*offset)?.to_string());
        }
        let mut parts = q.split_ascii_whitespace();
        let op = parts.next().unwrap_or_default();
        let offset = UnitOffset(parts.next().ok_or("missing offset")?.parse()?);
        let entry = unit.entry(offset)?;
        let label = name(dwarf, unit, &entry)?.unwrap_or_default();
        if op == "field" {
            let key = parts.next().ok_or("missing member")?;
            let mut cursor = unit.entries_at_offset(offset)?;
            let depth = cursor.next_dfs()?.unwrap().depth();
            while let Some(child) = cursor.next_dfs()? {
                if child.depth() <= depth {
                    break;
                }
                if child.depth() != depth + 1 || child.tag() != gimli::DW_TAG_member {
                    continue;
                }
                run.members_examined += 1;
                if name(dwarf, unit, child)?.as_deref() != Some(key) {
                    continue;
                }
                let (bit, width) = match child.attr_value(gimli::DW_AT_bit_size) {
                    Some(w) => (
                        child
                            .attr_value(gimli::DW_AT_data_bit_offset)
                            .and_then(|v| v.udata_value())
                            .ok_or("need a DWARF 5 bit offset")?,
                        w.udata_value().ok_or("bad bit width")?,
                    ),
                    None => (value::member_offset(child, &entry)? * 8, 0),
                };
                let ty = self.id(typedef_target(unit, child)?)?;
                return Ok(format!("{ty} {bit} {width}"));
            }
            return Ok("-".into());
        }
        if op == "align" {
            // Only when actually needed. A conventional layout query may build a full graph.
            let graph =
                self.image
                    .graph_at(dwarf, unit, offset, Instant::now() + Duration::from_secs(1), true)?;
            run.fallback.push((label, graph.nodes.len()));
            return match graph.nodes[graph.root] {
                Node::Aggregate { align, .. } => {
                    let corrected = natural(&graph.nodes.base, graph.root, 0)?;
                    eprintln!("existing graph alignment {align}, with base classes {corrected}");
                    Ok(corrected.to_string())
                }
                _ => Err(error("no aggregate layout")),
            };
        }
        if op != "shape" {
            return Err(error("unexpected compiler request"));
        }
        Ok(match entry.tag() {
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type => {
                let size = type_size(unit, &entry, 0)?;
                let align = entry
                    .attr_value(gimli::DW_AT_alignment)
                    .and_then(|v| v.udata_value())
                    .unwrap_or(0);
                let tag = if entry.tag() == gimli::DW_TAG_union_type {
                    "union"
                } else {
                    "struct"
                };
                format!("{tag} {size} {align} {label}")
            }
            gimli::DW_TAG_pointer_type => format!("ptr {}", self.id(typedef_target(unit, &entry)?)?),
            gimli::DW_TAG_base_type => match label.as_str() {
                "int" | "char" => label,
                "unsigned int" => "uint".into(),
                "unsigned char" => "uchar".into(),
                "long unsigned int" => "ulong".into(),
                _ => return Err(error(format!("unsupported scalar {label}"))),
            },
            tag => return Err(error(format!("unsupported DIE {tag:?}"))),
        })
    }

    fn compile(&self, source: &str) -> Result<Run> {
        fn send(input: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
            input.write_all(&(bytes.len() as u32).to_le_bytes())?;
            input.write_all(bytes)
        }
        let mut child = Command::new(std::env::var_os("ARO_WORKER").unwrap())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let diagnostics = std::thread::spawn(move || {
            let mut buf = vec![];
            let _ = err.by_ref().take(65536).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        });
        let mut run = Run::default();
        let exchange = (|| -> Result<()> {
            send(&mut input, source.as_bytes())?;
            for line in BufReader::new(output.take(256 * 1024)).lines() {
                let line = line?;
                if let Some(q) = line.strip_prefix("? ") {
                    if run.queries.len() >= 512 {
                        return Err(error("too many queries"));
                    }
                    let reply = self.answer(q, &mut run)?;
                    run.queries.push(q.into());
                    send(&mut input, reply.as_bytes())?;
                } else {
                    run.ir.push_str(&line);
                    run.ir.push('\n');
                }
            }
            Ok(())
        })();
        drop(input);
        if exchange.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        run.diagnostics = diagnostics.join().unwrap();
        run.success = status.success();
        exchange?;
        eprintln!(
            "{} | {} | {} | {:?} | {:?}",
            status,
            source.lines().next().unwrap_or_default(),
            run.ir.trim().replace('\n', " "),
            run.queries,
            run.fallback
        );
        if !run.success {
            eprintln!("{}", run.diagnostics);
        }
        Ok(run)
    }
}

// Test-only fallback for natural layout in this fixture. Ignore pointees, and
// refuse inconsistent offsets instead of silently inventing a packing rule.
fn natural(nodes: &[Node], index: usize, depth: u8) -> Result<usize> {
    if depth > 16 {
        return Err(error("nested base limit"));
    }
    let Node::Aggregate {
        align,
        size,
        bases,
        fields,
        ..
    } = &nodes[index]
    else {
        return Ok(node_layout(nodes, &[], index).ok_or("unknown alignment")?.1);
    };
    let mut n = *align;
    for (offset, child) in bases
        .iter()
        .copied()
        .chain(fields.iter().map(|f| (f.offset, f.ty)))
    {
        let child_align = natural(nodes, child, depth + 1)?;
        if offset % child_align as u64 != 0 {
            return Err(error("cannot infer packed alignment"));
        }
        n = n.max(child_align);
    }
    if size % n != 0 {
        return Err(error("inconsistent aggregate size"));
    }
    Ok(n)
}

impl Run {
    fn fields(&self) -> Vec<&str> {
        self.queries
            .iter()
            .filter_map(|q| q.strip_prefix("field ")?.split_once(' ').map(|p| p.1))
            .collect()
    }

    // Interpret only read instructions, against the bytes printed by the fixture.
    // No native addresses are ever passed to unsafe code.
    fn evaluate(&self, regions: &[(u64, &[u8])]) -> u64 {
        let mut stack: Vec<u64> = vec![];
        let mut bound = BTreeMap::new();
        let mut bits = None;
        let code: Vec<Vec<_>> = self
            .ir
            .lines()
            .map(|s| s.split_ascii_whitespace().collect())
            .collect();
        let labels: BTreeMap<_, _> = code
            .iter()
            .enumerate()
            .filter(|(_, s)| s[0] == "label")
            .map(|(i, s)| (s[1], i))
            .collect();
        let mut pc = 0;
        let mut locals = BTreeMap::new();
        for _ in 0..20000 {
            let words = &code[pc];
            pc += 1;
            let n = |s: &str| s.parse::<u32>().unwrap();
            match words.as_slice() {
                ["fn", "f"] => {}
                ["label", _] => {}
                ["jz", label] => {
                    if stack.pop().unwrap() == 0 {
                        pc = labels[label];
                    }
                }
                ["jump", label] => pc = labels[label],
                ["ltu"] => {
                    let rhs = stack.pop().unwrap();
                    let lhs = stack.pop().unwrap();
                    stack.push(u64::from(lhs < rhs));
                }
                ["local", name, "4", "4"] => {
                    let slot = locals.len() as u64;
                    assert!(bound.insert(*name, slot).is_none());
                    locals.insert(slot, 0u32);
                }
                ["init", name] => *locals.get_mut(&bound[name]).unwrap() = stack.pop().unwrap() as u32,
                ["inc32", name] => {
                    let v = locals.get_mut(&bound[name]).unwrap();
                    *v = v.wrapping_add(stack.pop().unwrap() as u32);
                }
                ["bind", sym, loc] => {
                    let rva = loc.strip_prefix("libxxx.so+0x").unwrap();
                    let base = regions[1].0 - 0x1234;
                    bound.insert(*sym, base + u64::from_str_radix(rva, 16).unwrap());
                }
                ["addr", "ports"] => stack.push(regions[0].0),
                ["addr", name] => stack.push(bound[name]),
                ["const", v] => stack.push(v.parse().unwrap()),
                ["index", stride] => {
                    let idx = stack.pop().unwrap();
                    *stack.last_mut().unwrap() += idx * u64::from(n(stride));
                }
                ["field", bit, width] => {
                    *stack.last_mut().unwrap() += u64::from(n(bit) / 8);
                    if n(width) != 0 {
                        bits = Some((n(bit) % 8, n(width)));
                    }
                }
                ["read", bytes, "0"] => {
                    let addr = stack.pop().unwrap();
                    if let Some(v) = locals.get(&addr) {
                        assert_eq!(*bytes, "4");
                        stack.push(u64::from(*v));
                        continue;
                    }
                    let (skip, width) = bits.take().unwrap_or((0, n(bytes) * 8));
                    let len = (skip + width).div_ceil(8) as usize;
                    let span = regions
                        .iter()
                        .find_map(|(base, data)| {
                            let off = usize::try_from(addr.checked_sub(*base)?).ok()?;
                            data.get(off..off.checked_add(len)?)
                        })
                        .expect("IR accessed bytes outside captured regions");
                    let mut value = [0u8; 8];
                    value[..len].copy_from_slice(span);
                    stack.push((u64::from_le_bytes(value) >> skip) & (u64::MAX >> (64 - width)));
                }
                ["cast", width, sign] => {
                    let shift = 64 - n(width);
                    let v = stack.pop().unwrap() << shift;
                    stack.push(if *sign == "1" {
                        ((v as i64) >> shift) as u64
                    } else {
                        v >> shift
                    });
                }
                ["add", width] => {
                    let v = stack.pop().unwrap();
                    let lhs = stack.last_mut().unwrap();
                    *lhs = lhs.wrapping_add(v) & (u64::MAX >> (64 - n(width)));
                }
                ["ret"] => {
                    assert_eq!(stack.len(), 1);
                    return stack[0];
                }
                _ => panic!("unexpected IR {words:?}"),
            }
        }
        panic!("no return")
    }
}

#[test]
#[ignore = "run with python3 tests/aro/run.py"]
fn verify() -> Result<()> {
    let path = PathBuf::from(std::env::var_os("ARO_FIXTURE").unwrap());
    let bytes = std::fs::read(&path)?;
    let obj = object::File::parse(bytes.as_slice())?;
    let image = offline::DwarfImage::load(&obj, 0, path, 32 << 20)?.unwrap();
    let dwarf = image.data.borrow();
    let mut units = dwarf.units();
    let unit = dwarf.unit(units.next()?.unwrap())?;
    assert!(units.next()?.is_none());
    let mut p = Provider {
        image: &image,
        dwarf: &dwarf,
        unit: &unit,
        index: BTreeMap::new(),
    };
    p.index()?;

    let output = Command::new(&image.path).output()?;
    assert!(output.status.success());
    let (line, data) = output
        .stdout
        .split_at(output.stdout.iter().position(|b| *b == b'\n').unwrap());
    let facts: Vec<u64> = std::str::from_utf8(line)?
        .split_whitespace()
        .map(|s| {
            if let Some(hex) = s.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).unwrap()
            } else {
                s.parse().unwrap()
            }
        })
        .collect();
    let [
        port_size,
        port_align,
        id_off,
        packet_size,
        packet_align,
        packet_id,
        vec_size,
        vec_align,
        ports,
        packet,
        expected,
        sum,
    ] = <[u64; 12]>::try_from(facts).unwrap();
    let (a, b) = data[1..].split_at(port_size as usize * 343);
    assert_eq!(b.len(), packet_size as usize);
    let regions = [(ports, a), (packet, b)];
    let ok = |source: &str| -> Result<Run> {
        let run = p.compile(source)?;
        assert!(run.success && !run.ir.is_empty(), "{source}\n{run:#?}");
        Ok(run)
    };
    let reject = |source: &str, reason: &str| -> Result<()> {
        let run = p.compile(source)?;
        assert!(
            !run.success && run.ir.is_empty() && run.diagnostics.contains(reason),
            "{source}\n{run:#?}"
        );
        Ok(())
    };
    let plain = ok("unsigned f(void) { return 42; }\n")?;
    assert!(plain.queries.is_empty());
    assert_eq!(plain.evaluate(&[]), 42);
    let shadow = ok("typedef char Port; unsigned f(void) {return sizeof(Port);}\n")?;
    assert_eq!(shadow.evaluate(&[]), 1);
    assert!(shadow.queries.is_empty());
    let size = ok("unsigned f(void) {return sizeof(Port);}\n")?;
    assert_eq!(size.evaluate(&[]), port_size);
    assert_eq!(size.queries.len(), 2);
    assert!(size.fields().is_empty() && size.fallback.is_empty());
    let wide = ok("extern struct Wide row; unsigned f(void) {return row.f2047 + row.f2047;}\n")?;
    assert_eq!(wide.fields(), ["f2047"]);
    assert_eq!(wide.queries.len(), 4);
    assert!(wide.fallback.is_empty());
    assert_eq!(wide.ir.matches("field 65504 0").count(), 2);
    eprintln!(
        "Wide: {} member names examined, {} fields injected",
        wide.members_examined,
        wide.fields().len()
    );
    let layout = ok(&format!(
        "_Static_assert(_Alignof(Port)=={port_align}, \"align\");\n\
         _Static_assert(__builtin_offsetof(Port,id)=={id_off}, \"id\");\n\
         _Static_assert(sizeof(struct Packet)=={packet_size}, \"packed size\");\n\
         _Static_assert(_Alignof(struct Packet)=={packet_align}, \"packed align\");\n\
         unsigned f(void) {{return __builtin_offsetof(struct Packet,id);}}\n"
    ))?;
    assert_eq!(layout.evaluate(&[]), packet_id);
    assert_eq!(layout.fields(), ["id", "id"]);
    let vector = ok("extern \"C++\" std::vector<int> ids; unsigned f(void) {return sizeof(ids);}\n")?;
    assert_eq!(vector.evaluate(&[]), vec_size);
    assert_eq!(vector.queries.len(), 2);
    assert!(vector.fallback.is_empty());
    let collision =
        ok("typedef char demo; extern \"C++\" demo::Node obj; unsigned f(void) {return sizeof(obj);}\n")?;
    assert_eq!(collision.evaluate(&[]), port_size);
    let address = ok("extern int some_var@libxxx.so+0x1234; int f(void) {return some_var;}\n")?;
    assert!(address.ir.starts_with("bind some_var libxxx.so+0x1234\n"));
    let aligned = ok("extern \"C++\" std::vector<int> ids; unsigned f(void) {return __alignof__(ids);}\n")?;
    assert_eq!(aligned.evaluate(&[]), vec_align);
    let wrapped = ok(
        "extern \"C++\" std::vector<int> ids; struct Wrap { char c; __typeof__(ids) v; }; unsigned f(void) {return __builtin_offsetof(struct Wrap, v);}\n",
    )?;
    assert_eq!(wrapped.evaluate(&[]), vec_align);
    let repeated = ok("extern Port ports[2]; unsigned f(void) {return ports[1].id + ports[0].id;}\n")?;
    assert_eq!(repeated.fields(), ["id"]);
    assert_eq!(repeated.ir.matches("read 4").count(), 2);
    assert_eq!(repeated.evaluate(&regions), 79);
    let scan = ok(
        "#define COUNT 343u\nextern Port ports[COUNT];\nunsigned f(void) {\n\
        unsigned sum = 0; for(unsigned i=0; i<COUNT; ++i) { if(ports[i].ready) sum+=ports[i].id; } return sum; }\n",
    )?;
    assert_eq!(scan.fields(), ["ready", "id"]);
    assert_eq!(scan.evaluate(&regions), sum);
    eprintln!("343 ports: IR and C++ agree on {sum}");
    let nested = ok(
        "#define FIRST 0\nextern Port ports[2];\nextern struct Packet pkt@libxxx.so+0x1234;\n\
        unsigned f(void) { return pkt.id + pkt.port->next->id + ports[FIRST].ready; }\n",
    )?;
    assert_eq!(nested.fields(), ["id", "port", "next", "id", "ready"]);
    assert_eq!(nested.ir.matches("read 8").count(), 2);
    assert_eq!(nested.evaluate(&regions), expected);
    assert!(nested.fallback.is_empty());
    let cpp = ok("extern \"C++\" demo::Node *p; unsigned f(void) {return p->next->id + p->id;}\n")?;
    assert_eq!(cpp.fields(), ["next", "id"]);
    assert_eq!(cpp.ir.matches("read 8").count(), 3);
    let call = ok(
        "int get_name(char *, unsigned *); int f(void) {char buf[256]; unsigned len=sizeof buf; return get_name(buf,&len);}\n",
    )?;
    assert!(call.ir.contains("local buf 256 1\nlocal len 4 4\nconst 256\ninit len\naddr get_name\naddr buf\naddr len\ncall_target 2\nret"));
    let bad = "extern \"C++\" demo::Node p@libxxx.so+0x1234; unsigned f(void) {return p.missing;}\n";
    reject(
        bad,
        &format!(
            "probe.c:1:{}: error: no member named 'missing'",
            bad.find("missing").unwrap() + 1
        ),
    )?;
    reject("extern int p@libxxx.so+wrong;\n", "invalid debugger declaration")?;
    reject(
        "extern int a,b@libxxx.so+0x1234;\n",
        "invalid debugger declaration",
    )?;
    reject(
        "extern int a@lib.so+0x1; extern int a@lib.so+0x2;\n",
        "invalid debugger declaration",
    )?;
    reject(
        "extern \"C++\" demo::Missing value;\n",
        "unknown C++ type 'demo::Missing'",
    )?;
    reject(
        "int f(void) {while (1) {} return 1;}\n",
        "unsupported IR node while_stmt",
    )?;
    reject(
        "int g(char *, unsigned *); int f(void) {return g(4);}\n",
        "error:",
    )?;
    let header = image.path.with_extension("h");
    std::fs::write(&header, "#error FILE_WAS_READ\n")?;
    let hidden = ok(&format!(
        "#if __has_include(\"{}\")\n#error exposed\n#endif\nint f(void) {{return 0;}}\n",
        header.display()
    ))?;
    assert_eq!(hidden.evaluate(&[]), 0);
    reject(
        &format!("#define PATH \"{}\"\n#include PATH\n", header.display()),
        "not found",
    )?;
    assert_eq!(ok("int f(void) {return 7;}\n")?.evaluate(&[]), 7);
    Ok(())
}
