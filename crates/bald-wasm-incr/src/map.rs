//! Update the report from the same CODE placement proof as the image.
pub fn rewrite(bytes: &[u8], layout: &bald_wasm_incr_reframe::Layout) -> Result<Vec<u8>, String> {
    use std::fmt::Write as _;
    const BAD: &str = "side-output contract: the recorded Wasm map does not match placements";
    let text = std::str::from_utf8(bytes).map_err(|_| BAD)?;
    let mut lines = text.lines();
    let header = lines.next().ok_or(BAD)?;
    if header != "    Addr      Off     Size Out     In      Symbol" {
        return Err(BAD.into());
    }
    let mut result = format!("{header}\n");
    let mut found = false;
    for line in lines {
        let mut cursor = 0;
        let mut fields = [0u64; 3];
        for field in &mut fields {
            while line
                .as_bytes()
                .get(cursor)
                .is_some_and(u8::is_ascii_whitespace)
            {
                cursor += 1;
            }
            let begin = cursor;
            while line
                .as_bytes()
                .get(cursor)
                .is_some_and(|b| !b.is_ascii_whitespace())
            {
                cursor += 1;
            }
            *field =
                u64::from_str_radix(line.get(begin..cursor).ok_or(BAD)?, 16).map_err(|_| BAD)?;
        }
        let [address, mut offset, mut size] = fields;
        let suffix = &line[cursor..];
        if let Some(section) = layout.sections.iter().find(|s| s.old_start == offset) {
            if size != section.old_end - section.old_start {
                return Err(BAD.into());
            }
            if section.code {
                found = true;
            }
            offset = section.new_start;
            size = section.new_end - section.new_start;
        } else if let Some(&(relative, span, old_span)) = layout.bodies.get(&offset) {
            if size != old_span {
                return Err(BAD.into());
            }
            offset = layout.code_base.checked_add(relative).ok_or(BAD)?;
            size = span;
        } else if offset != 0 {
            offset = layout.offset(offset).ok_or(BAD)?;
        }
        writeln!(result, "{address:8x} {offset:8x} {size:8x}{suffix}").map_err(|_| BAD)?;
    }
    if !found {
        return Err(BAD.into());
    }
    Ok(result.into_bytes())
}
