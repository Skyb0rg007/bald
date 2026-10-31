/// Splice each fragment's command run at its output's final position.
pub fn ordered<'a>(
    p: &bald_pe_write_prepare::Prepared<'_>,
    script: &'a bald_script_sections::Sections,
) -> Vec<Result<&'a bald_script_sections::Command, bald_pe_write_types::OutputSectionId>> {
    use bald_script_sections::Command;
    if script.inserts.is_empty() {
        return script.commands().iter().map(Ok).collect();
    }
    let mut groups: rustc_hash::FxHashMap<_, Vec<_>> = rustc_hash::FxHashMap::default();
    let mut pending = Vec::new();
    let mut last = None;
    for command in script.commands() {
        pending.push(command);
        if let Command::Output(o) = command {
            groups
                .entry(o.name.as_bytes())
                .or_default()
                .append(&mut pending);
            last = Some(o.name.as_bytes());
        }
    }
    if let Some(last) = last {
        groups.get_mut(last).unwrap().append(&mut pending);
    }
    let mut result = Vec::new();
    for &id in &p.order {
        if let Some(commands) = groups.remove(p.outsecs[id.index()].name.as_slice()) {
            result.extend(commands.into_iter().map(Ok));
        } else {
            result.push(Err(id));
        }
    }
    result.extend(pending.into_iter().map(Ok));
    result
}
