//! Native closure facts without reading or parsing code/data payloads. Selected
//! members are still fully parsed from current bytes before accepting a record.
use bald_relink_reuse::Key;
use bald_wasm_binary::binary::Reader;
use bald_wasm_sections::Sections;

pub fn native(bytes: &[u8], calls_needed: bool) -> Option<[u8; 16]> {
    let mut key = Key::default();
    key.bytes(b"wasm-native-extraction-v3");
    let mut calls = Vec::new();
    for section in Sections::new(bytes).ok()? {
        let section = section.ok()?;
        key.word(u64::from(section.id));
        if matches!(section.id, 10 | 11) {
            // Counts prove mask dimensions; selection does not consume bodies.
            key.optional(section.count.map(u64::from));
        } else if let Some(custom) = section.custom
            && custom.name.starts_with("reloc.")
        {
            // Only FUNCTION_INDEX_LEB presence feeds signature/variant choice.
            // Physical relocation offsets and unrelated addends do not select
            // archive members. Decode their framing without retaining them.
            if !calls_needed {
                continue;
            }
            let mut reader = Reader::new(custom.data);
            reader.u32().ok()?; // current target section index
            for _ in 0..reader.u32().ok()? {
                let kind = reader.byte().ok()?;
                if kind > 27 {
                    return None;
                }
                reader.u32().ok()?; // offset in the current body
                let index = reader.u32().ok()?;
                if kind == 0 {
                    calls.push(index);
                }
                if matches!(kind, 3..=5 | 8 | 9 | 11 | 21 | 23) {
                    reader.i32().ok()?;
                } else if matches!(kind, 14..=17 | 22 | 25 | 27) {
                    reader.i64().ok()?;
                }
            }
            reader.finish().ok()?;
        } else if let Some(custom) = section.custom {
            key.bytes(custom.name.as_bytes());
            if custom.name == "linking" {
                // Symbols, COMDATs and constructors select members. Debug,
                // producer/feature and ordinary custom payloads do not; the
                // current selected object still parses/emits those payloads.
                key.bytes(custom.data);
            }
        } else {
            // Types, imports, globals, elements, exports and chunk dimensions.
            key.bytes(section.data);
        }
    }
    calls.sort_unstable();
    calls.dedup();
    key.word(calls.len() as u64);
    for index in calls {
        key.word(u64::from(index));
    }
    Some(key.finish())
}
