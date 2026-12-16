#[derive(Default, Clone, Debug, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ElfInfoRequest {
    pub path: Option<String>,
    pub view: Option<String>,
    pub r#type: Option<String>,
    pub name: Option<String>,
    #[serde(default, deserialize_with = "elf_address")]
    pub address: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub module: Option<String>,
    #[serde(default, deserialize_with = "elf_address")]
    pub instance: Option<String>,
    pub runtime: Option<bool>,
}
#[derive(Default, Clone, Debug, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionSnapshotRequest {
    pub tid: Option<i32>,
    pub context: bool,
    pub stop_timeout_ms: Option<u32>,
    pub danger_resolve_symbols_while_paused: bool,
    pub frame_limit: Option<u32>,
    pub thread_limit: Option<u32>,
}
#[derive(Default, Clone, Debug, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RunProcessRequest {
    pub path: String,
    pub arg: Vec<String>,
    pub pause: bool,
}
#[derive(Default, Clone, Debug, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OpenCoreRequest {
    pub path: String,
    pub executable: Option<String>,
    pub debug_symbols: Option<String>,
    pub btf: Option<String>,
}

// ELF tools accept textual addresses as well as script BigInts.
fn elf_address<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Input {
        Text(String),
        Address(u64),
    }
    let input: Option<Input> = serde::Deserialize::deserialize(d)?;
    Ok(input.map(|v| match v {
        Input::Text(s) => s,
        Input::Address(a) => format!("0x{a:x}"),
    }))
}
