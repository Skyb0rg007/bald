use bald_llvm_irsymtab::{bitstream, has_symbol_layout, range};

pub fn producer_major(data: &[u8]) -> Option<u32> {
    let version = match bitstream::identification(data).ok()? {
        Some(producer) => producer.strip_prefix(b"LLVM")?.to_vec(),
        None => {
            let tables = bitstream::extract(data).ok()?;
            if !has_symbol_layout(tables.symbols) {
                return None;
            }
            range(tables.symbols, 4, tables.strings, 1).ok()?.to_vec()
        }
    };
    let digits = version.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || version.get(digits).is_some_and(|&b| b != b'.') {
        return None;
    }
    std::str::from_utf8(&version[..digits]).ok()?.parse().ok()
}

pub fn archive_producer_major(data: &[u8]) -> Option<u32> {
    if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return None;
    }
    let mut newest = None;
    let mut offset = bald_ar::ARCHIVE_MAGIC.len();
    // A malformed tail ends the walk; the archive reader reports it.
    while let Ok(header) = bald_ar::Header::at(data, offset) {
        let Some(size) = bald_ar::decimal_field(header.size_field()) else {
            break;
        };
        let Some(mut body) = bald_ar::member_body(data, header.body_start(), size) else {
            break;
        };
        // A BSD long name precedes the member's contents.
        if let Some(length) = header.name_field().strip_prefix(b"#1/") {
            let name = bald_ar::decimal_field(length).unwrap_or(0);
            body = body.get(name..).unwrap_or_default();
        }
        newest = newest.max(producer_major(body));
        let Some(next) = bald_ar::next_member(header.body_start(), size) else {
            break;
        };
        offset = next;
    }
    newest
}
