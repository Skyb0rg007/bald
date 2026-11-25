use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_pe_image_layout::{layout, symbols::Symbols};
use bald_pe_write_plan::{Def, PeOptions};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use bald_script_sections::Command;
mod environment;
mod statements;

mod walk;
pub fn place(prepared: &mut Prepared<'_>, objects: &[CoffObject<'_>], opts: &PeOptions) -> Result<()> {
    let Some(script) = &opts.script_sections else {
        return Ok(());
    };
    ensure!(opts.gnu_ld, "PE placement scripts require GNU ld mode");
    ensure!(!opts.icf.enabled(), "PE scripts with ICF need script-aware folding");
    bald_pe_script_synthetic::place(prepared, objects, opts)?;
    if prepared.script_outputs.iter().all(Option::is_none) {
        return Ok(());
    }
    let mut membership = vec![0u8; prepared.outsecs.len()];
    for id in &prepared.order {
        membership[id.index()] = 1;
    }
    if script.inserts.is_empty() {
        let mut order = Vec::new();
        for id in prepared.script_outputs.iter().copied().flatten() {
            if membership[id.index()] == 1 {
                membership[id.index()] = 2;
                order.push(id);
            }
        }
        for &id in &prepared.order {
            if membership[id.index()] == 1 {
                membership[id.index()] = 2;
                order.push(id);
            }
        }
        prepared.order = order;
    } else {
        let ids = &prepared.script_outputs;
        for (insert, range) in script.insert_groups() {
            let group: Vec<_> = range.filter_map(|i| ids[i]).filter(|id| membership[id.index()] == 1).collect();
            if group.is_empty() {
                continue;
            }
            for id in &group {
                membership[id.index()] = 2;
            }
            let anchor = prepared.out_index.get(insert.section.as_bytes()).copied();
            ensure!(
                anchor.is_none_or(|anchor| membership[anchor.index()] != 2),
                "PE INSERT cannot anchor a section to itself"
            );
            prepared.order.retain(|id| membership[id.index()] != 2);
            let at = if let Some(at) = prepared.order.iter().position(|id| Some(*id) == anchor) {
                at + usize::from(insert.after)
            } else {
                let rank = bald_pe_section_plan::rank(insert.section.as_bytes(), opts.machine)
                    .context("PE INSERT anchor section does not exist")?;
                prepared
                    .order
                    .iter()
                    .position(|id| {
                        bald_pe_section_plan::rank(&prepared.outsecs[id.index()].name, opts.machine)
                            .is_some_and(|next| next > rank)
                    })
                    .unwrap_or(prepared.order.len())
            };
            for id in &group {
                membership[id.index()] = 1;
            }
            prepared.order.splice(at..at, group);
        }
    }
    Ok(())
}
pub fn layout<'a>(
    prepared: &mut Prepared<'a>,
    pe_offset: usize,
    reuse: Option<&bald_relink_reuse::Session>,
    opts: &PeOptions,
    objects: &'a [CoffObject<'a>],
) -> Result<layout::ImageLayout> {
    let mut result = layout::place_sections_at(prepared, pe_offset, reuse, &opts.section_starts, &[], opts.image_base)?;
    if opts.script_sections.is_none() {
        return Ok(result);
    }
    // Only script links pay for convergence. Every pass resolves symbols from
    // the previous placement, then sizes inputs and symbols with one evaluator.
    for _ in 0..prepared.outsecs.len().saturating_add(2).max(8) {
        let mut symbols = bald_pe_image_layout::symbols::resolve(objects, opts, prepared)?;
        let imports = bald_pe_image_layout::symbols::import_addresses(prepared);
        bald_pe_gnu_symbols::define_all(&mut symbols, objects, prepared, &imports, opts);
        let program = walk::run(prepared, objects, opts, Some(&symbols), result.headers_size, false)?;
        let mut changed = false;
        for (kind, id, off, size) in program.tables {
            match kind {
                0 => {
                    changed |= prepared.runtime_pseudo_reloc != Some((id, off, size));
                    prepared.runtime_pseudo_reloc = Some((id, off, size));
                }
                1 => {
                    changed |= prepared.edata_offset != off;
                    prepared.edata_offset = off;
                }
                2 => {
                    changed |= prepared.script_reloc != Some((id, off, size));
                    prepared.script_reloc = Some((id, off, size));
                }
                _ => {
                    changed |=
                        prepared.debug_plan.as_ref().is_some_and(|plan| plan.out != id || plan.directory_off != off);
                    bald_pe_script_synthetic::move_debug(&mut prepared.debug_plan, id, off);
                }
            }
        }
        for (oi, si, off) in program.offsets {
            changed |= prepared.placements[oi][si].off != off;
            prepared.placements[oi][si].off = off;
        }
        for (id, (size, alignment)) in program.sizes {
            changed |= prepared.outsecs[id.index()].align != alignment;
            prepared.outsecs[id.index()].align = alignment;
            changed |= prepared.outsecs[id.index()].size != size;
            prepared.outsecs[id.index()].size = size;
        }
        let starts_by_id = program.starts;
        let before: Vec<_> = prepared.outsecs.iter().map(|s| s.rva).collect();
        result =
            layout::place_sections_at(prepared, pe_offset, None, &opts.section_starts, &starts_by_id, opts.image_base)?;
        if !changed && prepared.outsecs.iter().map(|s| s.rva).eq(before) {
            return Ok(result);
        }
    }
    anyhow::bail!("PE script section addresses do not converge")
}
pub fn define<'a>(
    symbols: &mut Symbols<'a>,
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    opts: &'a PeOptions,
    headers: u64,
) -> Result<()> {
    let Some(script) = &opts.script_sections else {
        return Ok(());
    };
    // With no named assignments there is nothing to publish into the symbol
    // table. The final write walk still validates expressions and assertions.
    if !script.commands().iter().any(|command| match command {
        Command::Assign(a) => !a.is_dot(),
        Command::Output(o) => {
            o.body.iter().any(|body| matches!(body, bald_script_sections::SecCommand::Assign(a) if !a.is_dot()))
        }
        Command::Discard(_) | Command::Assert(..) => false,
    }) {
        return Ok(());
    }
    let program = walk::run(prepared, objects, opts, Some(symbols), headers, true)?;
    for assignment in program.assignments {
        if assignment.provide
            && (symbols.definitions.contains_key(assignment.name) || symbols.absolutes.contains_key(assignment.name))
        {
            continue;
        }
        symbols.absolutes.remove(assignment.name);
        symbols.unresolved.remove(assignment.name);
        if let Some(out) = assignment.out.filter(|_| assignment.value >= opts.image_base) {
            symbols.replace_definition(assignment.name, Def::synthetic(assignment.value - opts.image_base, out));
        } else {
            symbols.definitions.remove(assignment.name);
            symbols.absolutes.insert(assignment.name, assignment.value);
        }
    }
    Ok(())
}
pub fn write(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    opts: &PeOptions,
    symbols: &Symbols<'_>,
    headers: u64,
) -> Result<()> {
    if opts.script_sections.is_none() {
        return Ok(());
    }
    let program = walk::run(prepared, objects, opts, Some(symbols), headers, true)?;
    for (out, offset, bytes) in program.data {
        let out = &prepared.outsecs[out.index()];
        if out.raw_size() == 0 {
            continue;
        }
        ensure!(offset + bytes.len() as u64 <= out.raw_size(), "PE script data is outside section storage");
        let offset = usize::try_from(out.file_off + offset)?;
        file.get_mut(offset..offset + bytes.len())
            .context("PE script generated data exceeds image")?
            .copy_from_slice(&bytes);
    }
    Ok(())
}
pub(crate) struct Assignment<'a> {
    name: &'a [u8],
    value: u64,
    out: Option<OutputSectionId>,
    provide: bool,
}
