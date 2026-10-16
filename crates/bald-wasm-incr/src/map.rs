//! Update the report from the same CODE placement proof as the image.
use std::collections::BTreeMap;

pub fn rewrite(
    bytes: &[u8],
    start: u64,
    old_end: u64,
    new_end: u64,
    base: u64,
    // Old body offset -> (new relative offset, new span, old span).
    bodies: &BTreeMap<u64, (u64, u64, u64)>,
) -> Result<Vec<u8>, String> {
    use std::fmt::Write as _;
    const BAD: &str = "side-output contract: the recorded Wasm map does not match CODE";
    let old_size = old_end.checked_sub(start).ok_or(BAD)?;
    let new_size = new_end.checked_sub(start).ok_or(BAD)?;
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
        if offset == start && suffix.trim() == "CODE" {
            if found || size != old_size {
                return Err(BAD.into());
            }
            found = true;
            size = new_size;
        } else if offset >= old_end {
            offset = new_end.checked_add(offset - old_end).ok_or(BAD)?;
        } else if offset >= start {
            let &(relative, span, old_span) = bodies.get(&offset).ok_or(BAD)?;
            if size != old_span {
                return Err(BAD.into());
            }
            offset = base.checked_add(relative).ok_or(BAD)?;
            size = span;
        }
        writeln!(result, "{address:8x} {offset:8x} {size:8x}{suffix}").map_err(|_| BAD)?;
    }
    if !found {
        return Err(BAD.into());
    }
    Ok(result.into_bytes())
}
