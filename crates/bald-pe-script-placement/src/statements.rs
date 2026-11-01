/// Splice each fragment's command run at its output's final position.
pub fn ordered<'a>(
    p: &bald_pe_write_prepare::Prepared<'_>,
    script: &'a bald_script_sections::Sections,
) -> Vec<Result<(usize, &'a bald_script_sections::Command), bald_pe_write_types::OutputSectionId>> {
    if script.inserts.is_empty() {
        return script.commands().iter().enumerate().map(Ok).collect();
    }
    let mut groups: rustc_hash::FxHashMap<_, Vec<_>> = rustc_hash::FxHashMap::default();
    let mut pending = Vec::new();
    let mut last = None;
    let ids = p.script_outputs.iter().copied();
    for (index, (command, id)) in script.commands().iter().zip(ids).enumerate() {
        pending.push((index, command));
        if let Some(id) = id {
            groups.entry(id).or_default().append(&mut pending);
            last = Some(id);
        }
    }
    if let Some(last) = last {
        groups.get_mut(&last).unwrap().append(&mut pending);
    }
    let mut result = Vec::new();
    for &id in &p.order {
        if let Some(commands) = groups.remove(&id) {
            result.extend(commands.into_iter().map(Ok));
        } else {
            result.push(Err(id));
        }
    }
    result.extend(pending.into_iter().map(Ok));
    result
}
