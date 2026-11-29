use crate::{Result, error};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

// procfs files can grow while the task runs (especially epoll and socket tables).
fn read(path: &Path) -> Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(4_194_305)
        .read_to_string(&mut text)?;
    if text.len() > 4_194_304 {
        return Err(error("procfs sample exceeds 4 MiB"));
    }
    Ok(text)
}

fn endpoint(raw: &str) -> Option<String> {
    let (ip, port) = raw.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::new();
    for word in ip.as_bytes().chunks_exact(8) {
        bytes.extend(
            u32::from_str_radix(std::str::from_utf8(word).ok()?, 16)
                .ok()?
                .to_ne_bytes(),
        );
    }
    match ip.len() {
        8 => Some(format!(
            "{}:{port}",
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)
        )),
        32 => Some(format!(
            "[{}]:{port}",
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)
        )),
        _ => None,
    }
}

fn sockets(root: &Path, issues: &mut Vec<String>) -> BTreeMap<String, Value> {
    let mut result = BTreeMap::new();
    for table in ["tcp", "tcp6", "udp", "udp6", "unix"] {
        let text = match read(&root.join("net").join(table)) {
            Ok(text) => text,
            Err(err) => {
                issues.push(format!("net/{table}: {err}"));
                continue;
            }
        };
        for line in text.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if table == "unix" {
                if fields.len() >= 7 {
                    result.insert(fields[6].into(),json!({"protocol":table,"state":fields[5],"path":fields.get(7..).map(|s| s.join(" "))}));
                }
            } else if fields.len() >= 10
                && let Some((tx, rx)) = fields[4].split_once(':')
            {
                result.insert(fields[9].into(), json!({"protocol":table,"local":endpoint(fields[1]),"peer":endpoint(fields[2]),"state":fields[3],
                    "txQueue":u64::from_str_radix(tx,16).ok(),"rxQueue":u64::from_str_radix(rx,16).ok()}));
            }
        }
    }
    result
}

fn epoll_watch(root: &Path, line: &str) -> Value {
    let mut fields = Map::new();
    let tokens: Vec<_> = line.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        if let Some((key, inline)) = tokens[i].split_once(':') {
            let value = if inline.is_empty() {
                i += 1;
                tokens.get(i).copied().unwrap_or("")
            } else {
                inline
            };
            fields.insert(key.into(), json!(value));
        }
        i += 1;
    }
    let fd = fields
        .get("tfd")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u32>().ok());
    let inode = fields
        .get("ino")
        .and_then(Value::as_str)
        .and_then(|s| u64::from_str_radix(s, 16).ok());
    let device = fields
        .get("sdev")
        .and_then(Value::as_str)
        .and_then(|s| u64::from_str_radix(s, 16).ok());
    let association = match fd.map(|fd| fs::metadata(root.join(format!("fd/{fd}")))) {
        Some(Ok(stat)) if inode.is_some() && device.is_some() => {
            let dev = stat.dev();
            let kernel_dev = (nix::libc::major(dev) as u64) << 20 | nix::libc::minor(dev) as u64;
            if inode == Some(stat.ino()) && device == Some(kernel_dev) {
                "matched"
            } else {
                "reused"
            }
        }
        Some(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => "closed",
        _ => "unknown",
    };
    let mask = fields
        .get("events")
        .and_then(Value::as_str)
        .and_then(|s| u32::from_str_radix(s, 16).ok());
    let names = [
        (nix::libc::EPOLLIN, "IN"),
        (nix::libc::EPOLLOUT, "OUT"),
        (nix::libc::EPOLLPRI, "PRI"),
        (nix::libc::EPOLLERR, "ERR"),
        (nix::libc::EPOLLHUP, "HUP"),
        (nix::libc::EPOLLRDHUP, "RDHUP"),
        (nix::libc::EPOLLET, "ET"),
        (nix::libc::EPOLLONESHOT, "ONESHOT"),
        (nix::libc::EPOLLEXCLUSIVE, "EXCLUSIVE"),
        (nix::libc::EPOLLWAKEUP, "WAKEUP"),
    ];
    let flags: Vec<_> = names
        .iter()
        .filter(|(bit, _)| mask.is_some_and(|mask| mask & (*bit as u32) != 0))
        .map(|(_, name)| *name)
        .collect();
    json!({"fd":fd,"eventNames":flags,"events":fields.get("events"),"inode":fields.get("ino"),"device":fields.get("sdev"),
        "data":fields.get("data"),"association":association})
}

fn descriptor(root: &Path, fd: u32) -> Value {
    let path = root.join(format!("fd/{fd}"));
    let mut row = json!({"fd":fd});
    let mut issues = Vec::new();
    let target = match fs::read_link(&path) {
        Ok(path) => path.to_string_lossy().into_owned(),
        Err(err) => {
            issues.push(format!("fd: {err}"));
            String::new()
        }
    };
    if !target.is_empty() {
        row["target"] = json!(target);
        row["deleted"] = json!(target.ends_with(" (deleted)"));
    }
    match fs::metadata(&path) {
        Ok(stat) => {
            row["inode"] = json!(stat.ino().to_string());
            let ty = stat.file_type();
            row["kind"] = json!(if target.starts_with("anon_inode:") {
                "anonymous"
            } else if target.starts_with("pipe:[") {
                "pipe"
            } else if ty.is_fifo() {
                "fifo"
            } else if ty.is_socket() {
                "socket"
            } else if ty.is_char_device() || ty.is_block_device() {
                "device"
            } else if ty.is_dir() {
                "directory"
            } else if ty.is_file() {
                "file"
            } else {
                "other"
            });
        }
        Err(err) => issues.push(format!("stat: {err}")),
    }
    match read(&root.join(format!("fdinfo/{fd}"))) {
        Ok(info) => {
            let mut details = Map::new();
            let mut watches = Vec::new();
            let mut marks = Vec::new();
            for line in info.lines() {
                if line.starts_with("tfd:") {
                    if watches.len() < 4096 {
                        watches.push(epoll_watch(root, line));
                    } else if watches.len() == 4096
                        && !issues.iter().any(|s| s == "epoll watches truncated")
                    {
                        issues.push("epoll watches truncated".into());
                    }
                    continue;
                }
                if line.starts_with("inotify ") || line.starts_with("fanotify ") {
                    marks.push(line);
                    continue;
                }
                if let Some((key, value)) = line.split_once(':') {
                    details.insert(key.into(), json!(value.trim()));
                }
            }
            if let Some(flags) = details
                .get("flags")
                .and_then(Value::as_str)
                .and_then(|s| u32::from_str_radix(s, 8).ok())
            {
                row["access"] = json!(if flags & nix::libc::O_PATH as u32 != 0 {
                    "path"
                } else {
                    match flags & 3 {
                        0 => "read",
                        1 => "write",
                        2 => "read-write",
                        _ => "unknown",
                    }
                });
            }
            if target.contains("[eventpoll]") {
                row["watches"] = json!(watches);
            }
            if !marks.is_empty() {
                row["marks"] = json!(marks);
            }
            if let Some(count) = details
                .get("eventfd-count")
                .and_then(Value::as_str)
                .and_then(|s| u64::from_str_radix(s, 16).ok())
            {
                row["eventCount"] = json!(count.to_string());
            }
            if let Some(mask) = details.get("sigmask") {
                row["signalMask"] = mask.clone();
            }
            if target.contains("[timerfd]") {
                row["timer"] = json!({"clock":details.get("clockid"),"remaining":details.get("it_value"),"interval":details.get("it_interval")});
            }
            row["info"] = Value::Object(details);
        }
        Err(err) => issues.push(format!("fdinfo: {err}")),
    }
    if !issues.is_empty() {
        row["issues"] = json!(issues);
    }
    row
}

// sysvipc tables describe the reader's IPC namespace. Never substitute the
// server's namespace when the target lives in a different one.
pub(super) fn ipc(root: &Path) -> Value {
    let mut result = json!({"scope":"namespace"});
    let mut issues = Vec::new();
    let path = root.join("ns/ipc");
    let mut collect = || -> Result<()> {
        // Pin the namespace across PID exit or a concurrent target setns.
        let namespace = fs::File::open(&path)?;
        let target = namespace.metadata()?;
        let local = fs::metadata("/proc/thread-self/ns/ipc")?;
        result["namespace"] = json!(format!("ipc:[{}]", target.ino()));
        if target.dev() == local.dev() && target.ino() == local.ino() {
            read_ipc_tables(&mut result, &mut issues);
        } else {
            // Namespace membership ends with this dedicated thread.
            std::thread::scope(|scope| -> Result<()> {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || -> Result<()> {
                        nix::sched::setns(&namespace, nix::sched::CloneFlags::CLONE_NEWIPC)?;
                        read_ipc_tables(&mut result, &mut issues);
                        Ok(())
                    })?
                    .join()
                    .map_err(|_| error("IPC sampling thread failed"))?
            })?;
        }
        Ok(())
    };
    if let Err(err) = collect() {
        issues.push(format!("IPC namespace: {err}"));
    }
    result["issues"] = json!(issues);
    result
}

fn read_ipc_tables(result: &mut Value, issues: &mut Vec<String>) {
    let tables = [
        ("shm", "sharedMemory"),
        ("msg", "messageQueues"),
        ("sem", "semaphores"),
    ];
    for (table, field) in tables {
        if let Some(text) = sample(Path::new("/proc/sysvipc"), table, issues) {
            let mut lines = text.lines();
            let headers: Vec<_> = lines
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .collect();
            let mut rows = Vec::new();
            for line in lines {
                let fields: Vec<_> = line.split_whitespace().collect();
                if rows.len() == 2048 || fields.len() != headers.len() {
                    issues.push(format!("sysvipc/{table}: incomplete table"));
                    break;
                }
                rows.push(
                    headers
                        .iter()
                        .zip(fields)
                        .map(|(k, v)| ((*k).to_owned(), json!(v)))
                        .collect::<Map<_, _>>(),
                );
            }
            result[field] = json!(rows);
        }
    }
}

fn locks_for_inode(text: &str, stat: &fs::Metadata) -> Vec<Value> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(id) = fields.next() else { continue };
        let mut fields = fields.peekable();
        let waiting = fields.next_if_eq(&"->").is_some();
        let (Some(kind), Some(policy), Some(access), Some(pid), Some(key), Some(start), Some(end)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let mut key = key.split(':');
        let major = key.next().and_then(|s| u32::from_str_radix(s, 16).ok());
        let minor = key.next().and_then(|s| u32::from_str_radix(s, 16).ok());
        let inode = key.next().and_then(|s| s.parse::<u64>().ok());
        if inode == Some(stat.ino())
            && major == Some(nix::libc::major(stat.dev()))
            && minor == Some(nix::libc::minor(stat.dev()))
        {
            rows.push(json!({"id":id.trim_end_matches(':'),"waiting":waiting,"kind":kind,"policy":policy,
                "access":access,"pid":pid.parse::<i32>().ok().filter(|n|*n>=0),"start":start,"end":end}));
        }
    }
    rows
}

pub(super) fn locks(root: &Path, fd: u32) -> Value {
    let mut issues = Vec::new();
    let mut row = json!({"fd":fd,"items":[]});
    match fs::metadata(root.join(format!("fd/{fd}"))) {
        Ok(stat) => {
            row["inode"] = json!(stat.ino().to_string());
            row["device"] = json!(format!(
                "{:x}:{:x}",
                nix::libc::major(stat.dev()),
                nix::libc::minor(stat.dev())
            ));
            if let Some(text) = sample(Path::new("/proc"), "locks", &mut issues) {
                row["items"] = json!(locks_for_inode(&text, &stat));
            }
        }
        Err(err) => issues.push(format!("fd/{fd}: {err}")),
    }
    row["issues"] = json!(issues);
    row
}

pub(super) fn descriptors(root: &Path, selected: Option<u32>) -> Result<Value> {
    let mut issues = Vec::new();
    let mut numbers = Vec::new();
    if let Some(fd) = selected {
        numbers.push(fd);
    } else {
        for entry in fs::read_dir(root.join("fd"))? {
            match entry {
                Ok(entry) => {
                    if let Some(fd) = entry
                        .file_name()
                        .to_str()
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        numbers.push(fd);
                    }
                }
                Err(err) => issues.push(format!("fd: {err}")),
            }
        }
        numbers.sort_unstable();
        if numbers.len() > 4096 {
            issues.push(format!(
                "showing first 4096 of {} descriptors",
                numbers.len()
            ));
            numbers.truncate(4096);
        }
    }
    let mut rows = Vec::new();
    let mut total_bytes = 0;
    for fd in numbers {
        let row = descriptor(root, fd);
        total_bytes += row.to_string().len();
        if !rows.is_empty() && total_bytes > 2 * 1024 * 1024 {
            issues.push(format!(
                "descriptor sample reached the response budget at fd {fd}"
            ));
            break;
        }
        rows.push(row);
    }
    if rows.iter().any(|row| row["kind"] == "socket") {
        let sockets = sockets(root, &mut issues);
        for row in &mut rows {
            if row["kind"] == "socket" {
                row["socket"] = row["inode"]
                    .as_str()
                    .and_then(|inode| sockets.get(inode))
                    .cloned()
                    .unwrap_or(Value::Null);
            }
        }
    }
    Ok(json!({"items":rows,"issues":issues}))
}

pub(super) fn mapping(root: &Path, address: u64, pages: bool) -> Result<Value> {
    let Some((file, map)) = crate::modules::map_entries(root)?
        .into_iter()
        .find(|(_, m)| m.contains(address))
    else {
        return Ok(Value::Null);
    };
    let mut row = json!({"start":crate::hex(map.start),"end":crate::hex(map.end),"offset":crate::hex(map.offset),
        "addressOffset":map.file_offset(address).map(crate::hex),"permissions":map.perms,"inode":file.inode.to_string(),
        "device":format!("{:x}:{:x}",file.major,file.minor),"path":String::from_utf8_lossy(&file.path)});
    if pages {
        match read(&root.join("smaps")) {
            Ok(text) => {
                let range = format!("{:x}-{:x}", map.start, map.end);
                let mut fields = Map::new();
                for line in text
                    .lines()
                    .skip_while(|s| s.split_whitespace().next() != Some(&range))
                    .skip(1)
                {
                    let Some((name, value)) = line.split_once(':') else {
                        break;
                    };
                    if name.contains(' ') {
                        break;
                    }
                    if matches!(
                        name,
                        "Rss" | "Pss" | "Private_Dirty" | "Shared_Dirty" | "Anonymous" | "Swap"
                    ) {
                        fields.insert(name.into(), json!(value.trim()));
                    }
                }
                if fields.is_empty() {
                    row["issues"] = json!(["mapping disappeared during smaps sample"]);
                }
                row["pages"] = Value::Object(fields);
            }
            Err(err) => row["issues"] = json!([err.to_string()]),
        }
    }
    Ok(row)
}

pub(super) fn thread(root: &Path, tid: i32) -> Result<Value> {
    let task = crate::procfs::task_path(root, tid);
    let mut row = json!({"tid":tid});
    let mut issues = Vec::new();
    match crate::procfs::Status::read(&task) {
        Ok(status) => {
            row["state"] = json!(status.field("State"));
            row["signals"] = json!(status.signals());
        }
        Err(err) => issues.push(format!("status: {err}")),
    }
    match read(&task.join("wchan")) {
        Ok(value) => row["wchan"] = json!(value.trim()),
        Err(err) => issues.push(format!("wchan: {err}")),
    }
    match read(&task.join("syscall")) {
        Ok(raw) => {
            let mut fields = raw.split_whitespace();
            let number = fields.next().and_then(|s| s.parse::<u64>().ok());
            let args: Vec<_> = fields.take(6).collect();
            row["syscall"] = json!({"raw":raw.trim(),"number":number});
            if let Some(number) = number {
                let table = super::syscalls::query(Some(number), None);
                let entry = &table["syscalls"][0];
                row["syscall"]["name"] = entry["name"].clone();
                let mut decoded = Vec::new();
                for (slot, raw) in args.iter().enumerate() {
                    let name = entry["parameters"][slot]["name"].as_str().unwrap_or("");
                    let mut arg = json!({"name":name,"raw":raw});
                    if let Ok(value) = u64::from_str_radix(raw.trim_start_matches("0x"), 16) {
                        if matches!(
                            name,
                            "fd" | "epfd" | "oldfd" | "dfd" | "dirfd" | "sockfd" | "ufd"
                        ) && let Ok(fd) = u32::try_from(value)
                        {
                            let sample = descriptors(root, Some(fd))?;
                            arg["resource"] = sample["items"][0].clone();
                            if !sample["issues"].as_array().is_none_or(Vec::is_empty) {
                                arg["issues"] = sample["issues"].clone();
                            }
                        } else if entry["name"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("futex"))
                            && matches!(name, "uaddr" | "uaddr2")
                        {
                            arg["mapping"] = mapping(root, value, false)?;
                        }
                    }
                    decoded.push(arg);
                }
                row["syscall"]["args"] = json!(decoded);
            }
        }
        Err(err) => issues.push(format!("syscall: {err}")),
    }
    row["issues"] = json!(issues);
    Ok(row)
}

fn sample(root: &Path, file: &str, issues: &mut Vec<String>) -> Option<String> {
    read(&root.join(file))
        .map_err(|err| issues.push(format!("{file}: {err}")))
        .ok()
}

pub(super) fn context(root: &Path) -> Value {
    let mut issues = Vec::new();
    let mut row = json!({});
    match crate::procfs::Status::read(root) {
        Ok(status) => {
            row["signals"] = json!(status.signals());
            for key in [
                "Uid",
                "Gid",
                "CapInh",
                "CapPrm",
                "CapEff",
                "CapBnd",
                "CapAmb",
                "Seccomp",
                "Seccomp_filters",
                "NoNewPrivs",
            ] {
                if let Some(value) = status.field(key) {
                    row["credentials"][key] = json!(value);
                }
            }
        }
        Err(err) => issues.push(format!("status: {err}")),
    }
    match fs::read_dir(root.join("ns")) {
        Ok(entries) => {
            for entry in entries {
                match entry.and_then(|entry| Ok((entry.file_name(), fs::read_link(entry.path())?)))
                {
                    Ok((name, path)) => {
                        row["namespaces"][name.to_string_lossy().as_ref()] = json!(path)
                    }
                    Err(err) => issues.push(format!("ns: {err}")),
                }
            }
        }
        Err(err) => issues.push(format!("ns: {err}")),
    }
    if let Some(text) = sample(root, "limits", &mut issues) {
        let mut limits = Map::new();
        let mut lines = text.lines();
        if let Some(header) = lines.next()
            && let (Some(soft), Some(hard), Some(units)) = (
                header.find("Soft Limit"),
                header.find("Hard Limit"),
                header.find("Units"),
            )
        {
            for line in lines {
                if let (Some(name), Some(soft), Some(hard)) = (
                    line.get(..soft),
                    line.get(soft..hard),
                    line.get(hard..units),
                ) {
                    limits.insert(name.trim().into(),json!({"soft":soft.trim(),"hard":hard.trim(),"units":line.get(units..).unwrap_or("").trim()}));
                }
            }
        }
        row["limits"] = Value::Object(limits);
    }
    if let Some(text) = sample(root, "mountinfo", &mut issues) {
        row["mounts"] = json!(text.lines().filter_map(|line| {
            let (mount,object) = line.split_once(" - ")?;
            let m:Vec<_> = mount.split_whitespace().collect();
            let o:Vec<_> = object.split_whitespace().collect();
            (m.len()>=6 && o.len()>=3).then(||json!({"id":m[0],"parent":m[1],"device":m[2],"root":m[3],"mountPoint":m[4],"options":m[5],"filesystem":o[0],"source":o[1]}))
        }).collect::<Vec<_>>());
    }
    if let Some(text) = sample(root, "cgroup", &mut issues) {
        row["cgroups"] = json!(text.lines().filter_map(|line| {
            let mut parts = line.splitn(3,':');
            Some(json!({"hierarchy":parts.next()?,"controllers":parts.next()?,"path":parts.next()?}))
        }).collect::<Vec<_>>());
    }
    match fs::read_dir(root.join("fd")) {
        Ok(entries) => row["fdCount"] = json!(entries.count()),
        Err(err) => issues.push(format!("fd: {err}")),
    }
    row["issues"] = json!(issues);
    row
}

pub(super) fn pressure(root: &Path, tid: i32) -> Value {
    let mut row = json!({"tid":tid});
    let mut issues = Vec::new();
    let task = crate::procfs::task_path(root, tid);
    if let Some(sched) = sample(&task, "schedstat", &mut issues) {
        let mut fields = sched.split_whitespace();
        row["cpuRunNs"] = json!(fields.next());
        row["cpuWaitNs"] = json!(fields.next());
        row["cpuTimeslices"] = json!(fields.next());
    }
    if let Some(stat) = sample(&task, "stat", &mut issues)
        && let Some((_, fields)) = stat.rsplit_once(") ")
    {
        let fields: Vec<_> = fields.split_whitespace().collect();
        row["startTicks"] = json!(fields.get(19));
        row["blockIoDelayTicks"] = json!(fields.get(39));
        row["ticksPerSecond"] = json!(unsafe { nix::libc::sysconf(nix::libc::_SC_CLK_TCK) });
    }
    // Query only a TID observed under the live target's task directory.
    if row["startTicks"].is_string() {
        unsafe extern "C" {
            fn aidbg_task_delays(tid: u32, values: *mut u64, count: *mut u32) -> i32;
        }
        let mut values = [0u64; 4];
        let mut count = 0;
        let err = unsafe { aidbg_task_delays(tid as u32, values.as_mut_ptr(), &mut count) };
        if err == 0 {
            if let Ok(setting) = read(Path::new("/proc/sys/kernel/task_delayacct"))
                && setting.trim() == "0"
            {
                issues.push(
                    "kernel.task_delayacct is currently disabled; counters may be incomplete"
                        .into(),
                );
            }
            for (key, value) in [
                "cpuDelayNs",
                "blockIoDelayNs",
                "swapInDelayNs",
                "reclaimDelayNs",
            ]
            .iter()
            .zip(values)
            .take(count as usize)
            {
                row[*key] = json!(value.to_string());
            }
        } else {
            issues.push(format!(
                "taskstats: {}",
                std::io::Error::from_raw_os_error(err)
            ));
        }
    }
    if let Some(groups) = sample(root, "cgroup", &mut issues)
        && let Some(group) = groups.lines().find_map(|s| s.strip_prefix("0::"))
    {
        row["cgroup"] = json!(group);
        let mount = Path::new("/sys/fs/cgroup");
        let relative = Path::new(group).strip_prefix("/").ok().filter(|path| {
            path.components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        });
        if let Some(path) = relative
            .and_then(|p| fs::canonicalize(mount.join(p)).ok())
            .filter(|p| p.starts_with(mount))
            && mount.join("cgroup.controllers").is_file()
        {
            for file in [
                "cpu.stat",
                "memory.events",
                "memory.current",
                "memory.max",
                "io.stat",
                "cpu.pressure",
                "memory.pressure",
                "io.pressure",
            ] {
                if let Some(text) = sample(&path, file, &mut issues) {
                    row["groupCounters"][file] = json!(text.trim());
                }
            }
        } else {
            issues.push("target cgroup is not reachable through the server cgroup v2 mount".into());
        }
    }
    row["issues"] = json!(issues);
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, os::fd::AsRawFd};
    #[test]
    fn finds_private_queue_in_target_ipc_namespace() -> Result<()> {
        use nix::libc;
        struct Queue(i32);
        impl Drop for Queue {
            fn drop(&mut self) {
                unsafe { libc::msgctl(self.0, libc::IPC_RMID, std::ptr::null_mut()) };
            }
        }
        let id = unsafe { libc::msgget(libc::IPC_PRIVATE, 0o600) };
        if id < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let _queue = Queue(id);
        let sample = ipc(Path::new("/proc/self"));
        let expected = id.to_string();
        assert!(
            sample["messageQueues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["msqid"] == expected && row["qnum"] == "0"),
            "{sample}"
        );
        Ok(())
    }

    #[test]
    fn associates_locks_and_waiters_by_device_and_inode() -> Result<()> {
        let file = tempfile::tempfile()?;
        file.lock()?;
        let stat = file.metadata()?;
        let sample = locks(Path::new("/proc/self"), file.as_raw_fd() as u32);
        assert!(
            sample["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["kind"] == "FLOCK"
                    && row["waiting"] == false
                    && row["pid"] == std::process::id())
        );
        let key = format!(
            "{:x}:{:x}:{}",
            nix::libc::major(stat.dev()),
            nix::libc::minor(stat.dev()),
            stat.ino()
        );
        let text = format!(
            "7: POSIX ADVISORY WRITE 19 {key} 4 32\n7: -> POSIX ADVISORY READ 21 {key} 4 16\n8: OFDLCK ADVISORY WRITE -1 {key} 33 EOF"
        );
        let rows = locks_for_inode(&text, &stat);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1]["id"], rows[0]["id"]);
        assert_eq!(rows[1]["waiting"], true);
        assert_eq!(rows[1]["end"], "16");
        assert!(rows[2]["pid"].is_null());
        Ok(())
    }

    #[test]
    fn associates_socket_and_epoll_watch_in_the_same_sample() -> Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let poll = nix::sys::epoll::Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC)?;
        let event = nix::sys::epoll::EpollEvent::new(nix::sys::epoll::EpollFlags::EPOLLIN, 1);
        poll.add(&listener, event)?;
        let root = Path::new("/proc/self");
        let sock = descriptors(root, Some(listener.as_raw_fd() as u32))?;
        assert_eq!(
            sock["items"][0]["socket"]["local"],
            listener.local_addr()?.to_string()
        );
        let epoll = descriptor(root, poll.0.as_raw_fd() as u32);
        let watch = &epoll["watches"][0];
        assert_eq!(watch["fd"], listener.as_raw_fd());
        assert_eq!(watch["association"], "matched");
        assert!(
            watch["eventNames"]
                .as_array()
                .unwrap()
                .contains(&json!("IN"))
        );
        Ok(())
    }
}
