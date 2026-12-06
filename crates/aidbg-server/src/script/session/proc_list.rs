use super::*;
pub(super) fn process_argv0(path: &std::path::Path) -> Option<String> {
    let cmdline = fs::File::open(path.join("cmdline")).ok()?;
    let mut bytes = Vec::new();
    BufReader::new(cmdline)
        .take(4096)
        .read_until(0, &mut bytes)
        .ok()?;
    if bytes.last() != Some(&0) {
        return None;
    }
    bytes.pop();
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn processes(args: crate::rpc::ProcessListRequest) -> Result<Value> {
    let fields = if args.fields.is_empty() {
        vec![
            "pid",
            "ppid",
            "name",
            if args.threads { "tid" } else { "threads" },
        ]
    } else {
        args.fields.iter().map(String::as_str).collect()
    };
    if let Some(field) = fields.iter().find(|&&field| {
        !matches!(
            field,
            "pid" | "ppid" | "name" | "threads" | "tid" | "argv0" | "args"
        ) || (field == "tid" && !args.threads)
    }) {
        return Err(error(format!("invalid process list field {field:?}")));
    }
    if args.limit == Some(0) {
        return Err(error("process list limit must be positive"));
    }
    let pattern = args.pattern.as_deref().map(str::to_lowercase);
    let mut rows = Vec::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let path = entry.path();
        let Ok(status) = procfs::Status::read(&path) else {
            continue;
        };
        if procfs::is_kernel_thread(&path, &status) {
            continue;
        }
        let name = status.name().unwrap_or_default();
        let command_line: Vec<_> = if fields.contains(&"args") || pattern.is_some() {
            let cmdline = fs::read(path.join("cmdline")).unwrap_or_default();
            cmdline
                .strip_suffix(&[0])
                .unwrap_or(&cmdline)
                .split(|&byte| byte == 0)
                .filter(|arg| !arg.is_empty() || !cmdline.is_empty())
                .map(|arg| String::from_utf8_lossy(arg).into_owned())
                .collect()
        } else {
            Vec::new()
        };
        // Linux comm stores at most 15 bytes. Use a matching full argv[0] for
        // display only, while preserving comm in structured results.
        let use_display_name = fields.contains(&"name") && name.len() == 15;
        let argv0 = command_line
            .first()
            .filter(|value| !value.is_empty())
            .cloned()
            .or_else(|| {
                (use_display_name || fields.contains(&"argv0"))
                    .then(|| process_argv0(&path))
                    .flatten()
            });
        let display_name = argv0
            .as_deref()
            .and_then(|arg| arg.rsplit('/').next())
            .filter(|arg| {
                use_display_name
                    && arg.len() > name.len()
                    && arg.starts_with(&name)
                    && !arg.chars().any(char::is_control)
            })
            .unwrap_or(&name);
        if let Some(pattern) = &pattern
            && !pid.to_string().contains(pattern)
            && !name.to_lowercase().contains(pattern)
            && !command_line.join(" ").to_lowercase().contains(pattern)
        {
            continue;
        }
        let ppid = status
            .field("PPid")
            .and_then(|value| value.parse::<i32>().ok());
        let count = status
            .field("Threads")
            .and_then(|value| value.parse::<u32>().ok());
        let row = Process {
            display_name: use_display_name.then(|| display_name.to_string()),
            pid: fields.contains(&"pid").then_some(pid),
            ppid: fields.contains(&"ppid").then_some(ppid),
            name: fields.contains(&"name").then_some(name),
            argv0: fields.contains(&"argv0").then_some(argv0),
            threads: fields.contains(&"threads").then_some(count),
            args: fields.contains(&"args").then_some(command_line),
            tid: None,
        };
        let row = Arc::new(row);
        if args.threads {
            let Ok(tasks) = fs::read_dir(path.join("task")) else {
                continue;
            };
            for task in tasks.flatten() {
                let Some(tid) = task
                    .file_name()
                    .to_str()
                    .and_then(|value| value.parse::<i32>().ok())
                else {
                    continue;
                };
                rows.push((pid, tid, row.clone()));
            }
        } else {
            rows.push((pid, pid, row));
        }
    }
    rows.sort_by_key(|(pid, tid, _)| (*pid, *tid));
    let offset = args.offset as usize;
    let limit = args.limit.map_or(usize::MAX, |limit| limit as usize);
    let next = offset.saturating_add(limit);
    let total = rows.len();
    let next_offset = (next < total).then_some(next);
    let items: Vec<_> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, tid, row)| {
            let mut row = (*row).clone();
            if fields.contains(&"tid") {
                row.tid = Some(tid);
            }
            row
        })
        .collect();
    Ok(serde_json::to_value(ProcessPage {
        items,
        total,
        offset,
        next_offset,
    })?)
}
#[derive(Clone, serde::Serialize)]
struct Process {
    #[serde(rename = "displayName")]
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ppid: Option<Option<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv0: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threads: Option<Option<u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    args: Option<Vec<String>>,
}
#[derive(serde::Serialize)]
struct ProcessPage {
    pub items: Vec<Process>,
    pub total: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
}
