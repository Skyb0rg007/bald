use bald_wasm_incr_reframe::{Bodies, Fields, Layout, Section, rebuild};
use bald_wasm_options::Options;

fn linear(layout: &Layout, at: u64) -> Option<u64> {
    let section = layout
        .sections
        .iter()
        .find(|s| s.old_start <= at && at < s.old_end)?;
    if at == section.old_start {
        return Some(section.new_start);
    }
    if !section.code {
        return section
            .new_payload
            .checked_add(at.checked_sub(section.old_payload)?);
    }
    if let Some(&(body, relative)) = layout.fields.get(&at) {
        return layout
            .code_base
            .checked_add(layout.bodies.get(&body)?.0)?
            .checked_add(relative);
    }
    let (&body, &(relative, _, old_span)) = layout.bodies.range(..=at).next_back()?;
    (at - body < old_span).then(|| layout.code_base + relative + at - body)
}

#[test]
fn offset_search_preserves_headers_gaps_bodies_fields_and_half_open_bounds() {
    for count in [0, 1, 8, 16, 17, 32, 33, 64, 257, 1024] {
        let mut layout = Layout {
            sections: Vec::new(),
            bodies: Bodies::new(),
            fields: Fields::new(),
            code_base: 1 << 24,
        };
        let mut start = 64;
        let mut queries = vec![0, 1, 63, u64::MAX];
        for i in 0..count {
            let size = 40 + i as u64 % 7;
            let payload = start + 3;
            let code = i % 3 == 1;
            layout.sections.push(Section {
                old_start: start,
                old_payload: payload,
                old_end: start + size,
                new_start: start + 1000,
                new_payload: payload + 1001,
                new_end: start + size + 1001,
                code,
            });
            if code {
                layout.bodies.insert(payload, (i as u64 * 100, 10, 8));
                layout
                    .bodies
                    .insert(payload + 24, (i as u64 * 100 + 40, 10, 8));
                layout.fields.insert(payload + 2, (payload, 5));
                layout.fields.insert(payload + 18, (u64::MAX, 0));
            }
            queries.extend(start - 1..=start + size + 1);
            start += size + i as u64 % 3;
        }
        for at in queries {
            assert_eq!(
                layout.offset(at),
                linear(&layout, at),
                "count={count} at={at}"
            );
        }
    }
}

#[test]
fn rebuilding_many_custom_sections_keeps_the_search_order_invariant() {
    use bald_wasm_binary::binary::{name, section};
    let mut image = b"\0asm\x01\0\0\0".to_vec();
    for i in 0..65 {
        if i == 32 {
            section(&mut image, 10, &[0]);
        }
        let mut custom = Vec::new();
        name(&mut custom, &format!("custom_{i}"));
        custom.extend([0xff, 0, i]);
        section(&mut image, 0, &custom);
    }
    let (output, layout) = rebuild(
        &image,
        &[0],
        Bodies::new(),
        Fields::new(),
        &Options::default(),
        &[],
    )
    .unwrap();
    assert_eq!(output, image);
    assert_eq!(layout.sections.len(), 66);
    assert!(
        layout
            .sections
            .windows(2)
            .all(|s| s[0].old_end <= s[1].old_start)
    );
    for at in 0..=image.len() as u64 {
        assert_eq!(layout.offset(at), linear(&layout, at), "at={at}");
    }
}
