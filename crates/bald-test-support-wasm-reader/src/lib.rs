pub fn leb(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

pub fn name(bytes: &[u8], at: &mut usize) -> String {
    let length = leb(bytes, at) as usize;
    let text = String::from_utf8_lossy(&bytes[*at..*at + length]).into_owned();
    *at += length;
    text
}

/// The payload of each section, with custom sections keyed by name.
pub fn sections(module: &[u8]) -> Vec<(u8, String, &[u8])> {
    let mut at = 8;
    let mut out = Vec::new();
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut payload = at;
        let name = if id == 0 { name(module, &mut payload) } else { String::new() };
        out.push((id, name, &module[payload..end]));
        at = end;
    }
    out
}

/// The payload of the first section with this `id` (and, for custom
/// sections, this name).
pub fn section(module: &[u8], id: u8, custom: &str) -> Vec<u8> {
    let mut at = 8;
    while at < module.len() {
        let section_id = module[at];
        at += 1;
        let size = leb(module, &mut at) as usize;
        let end = at + size;
        let mut start = at;
        if section_id == id && (id != 0 || name(module, &mut start) == custom) {
            return module[start..end].to_vec();
        }
        at = end;
    }
    Vec::new()
}

/// The function names of the `name` section, by function index.
pub fn function_names(module: &[u8]) -> Vec<(u64, String)> {
    let Some((_, _, payload)) = sections(module).into_iter().find(|(id, name, _)| *id == 0 && name == "name") else {
        return Vec::new();
    };
    let mut at = 0;
    while at < payload.len() {
        let kind = payload[at];
        at += 1;
        let size = leb(payload, &mut at) as usize;
        let end = at + size;
        if kind == 1 {
            let count = leb(payload, &mut at);
            return (0..count)
                .map(|_| {
                    let index = leb(payload, &mut at);
                    (index, name(payload, &mut at))
                })
                .collect();
        }
        at = end;
    }
    Vec::new()
}

/// The export names of a module, in export-section order.
pub fn export_names(module: &[u8]) -> Vec<String> {
    let payload = section(module, 7, "");
    if payload.is_empty() {
        return Vec::new();
    }
    let mut at = 0;
    let count = leb(&payload, &mut at);
    (0..count)
        .map(|_| {
            let export = name(&payload, &mut at);
            at += 1;
            leb(&payload, &mut at);
            export
        })
        .collect()
}
