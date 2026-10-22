//! Update the report from the same CODE placement proof as the image.
fn prefix(size: u64) -> u64 {
    u64::from((64 - size.leading_zeros()).max(1).div_ceil(7))
}

fn framed_body(
    layout: &bald_wasm_incr_reframe::Layout,
    offset: u64,
    size: u64,
) -> Option<(u64, u64)> {
    // Final bodies have a canonical u32 size prefix. The placement proof
    // names their contents; LLD's map rows include the prefix too.
    let (&old, &(relative, span, old_span)) = layout
        .bodies
        .range(offset..=offset.checked_add(5)?)
        .find(|&(&body, &(_, _, bytes))| body.checked_sub(prefix(bytes)) == Some(offset))?;
    if old_span.checked_add(old.checked_sub(offset)?)? != size {
        return None;
    }
    Some((
        layout
            .code_base
            .checked_add(relative)?
            .checked_sub(prefix(span))?,
        span.checked_add(prefix(span))?,
    ))
}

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
        let mut no_address = false;
        for (index, field) in fields.iter_mut().enumerate() {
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
            let token = line.get(begin..cursor).ok_or(BAD)?;
            if index == 0 && token == "-" {
                no_address = true;
            } else {
                *field = u64::from_str_radix(token, 16).map_err(|_| BAD)?;
            }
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
        } else if let Some((start, span)) = no_address
            .then(|| framed_body(layout, offset, size))
            .flatten()
        {
            offset = start;
            size = span;
        } else if offset != 0 {
            offset = layout.offset(offset).ok_or(BAD)?;
        }
        if no_address {
            writeln!(result, "       - {offset:8x} {size:8x}{suffix}").map_err(|_| BAD)?;
        } else {
            writeln!(result, "{address:8x} {offset:8x} {size:8x}{suffix}").map_err(|_| BAD)?;
        }
    }
    if !found {
        return Err(BAD.into());
    }
    Ok(result.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::rewrite;
    use bald_wasm_incr_reframe::{Layout, Section};
    use std::collections::BTreeMap;

    #[test]
    fn nested_rows_follow_body_prefix_growth_and_section_shifts() {
        let layout = Layout {
            sections: vec![
                Section {
                    old_start: 10,
                    old_payload: 13,
                    old_end: 142,
                    new_start: 10,
                    new_payload: 13,
                    new_end: 144,
                    code: true,
                },
                Section {
                    old_start: 142,
                    old_payload: 144,
                    old_end: 152,
                    new_start: 144,
                    new_payload: 146,
                    new_end: 154,
                    code: false,
                },
            ],
            bodies: BTreeMap::from([(15, (3, 128, 127))]),
            fields: BTreeMap::new(),
            code_base: 13,
        };
        let text = concat!(
            "    Addr      Off     Size Out     In      Symbol\n",
            "       -        a       84 CODE\n",
            "       -        e       80         input.o:(f)\n",
            "       -        e       80                 f\n",
            "     400       92        4                 data\n",
        );
        let output = String::from_utf8(rewrite(text.as_bytes(), &layout).unwrap()).unwrap();
        assert!(output.contains("       -        a       86 CODE\n"));
        assert!(output.contains("       -        e       82         input.o:(f)\n"));
        assert!(output.contains("       -        e       82                 f\n"));
        assert!(output.contains("     400       94        4                 data\n"));
        assert!(rewrite(text.replace("       80", "       7f").as_bytes(), &layout).is_err());
    }
}
