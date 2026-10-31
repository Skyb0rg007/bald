//! Output-section roots retained for GNU start/stop references.
pub fn roots(
    objects: &[bald_coff::CoffObject<'_>],
    script: Option<&bald_script_sections::Sections>,
    i386: bool,
) -> Vec<bald_pe_write_types::InputSectionRef> {
    let mut names = rustc_hash::FxHashSet::default();
    for object in objects {
        for symbol in &object.symbols {
            if symbol.section_number != 0 || symbol.value != 0 {
                continue;
            }
            let name = object.symbol_name(symbol);
            let name = if i386 {
                name.strip_prefix(b"_").unwrap_or(name)
            } else {
                name
            };
            if let Some(section) = name
                .strip_prefix(b"__start_")
                .or_else(|| name.strip_prefix(b"__stop_"))
            {
                names.insert(section);
            }
        }
    }
    if names.is_empty() {
        return Vec::new();
    }
    let mut result = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        for si in 0..object.sections.len() {
            let input = object.section_name_at(si);
            let output = script
                .and_then(|script| {
                    script.commands().iter().find_map(|c| {
                        let output = c.output()?;
                        output
                            .body
                            .iter()
                            .any(|b| {
                                matches!(b, bald_script_sections::SecCommand::Input(spec)
                    if spec.matches(object.name.as_str().into(), input, 0))
                            })
                            .then_some(output.name.as_bytes())
                    })
                })
                .unwrap_or_else(|| input.split(|&c| c == b'$').next().unwrap_or(input));
            if names.contains(output) {
                result.push(bald_pe_write_types::InputSectionRef::from_indices_unchecked(oi, si));
            }
        }
    }
    result
}
