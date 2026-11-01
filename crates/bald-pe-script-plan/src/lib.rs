//! Select and lay out PE input contributions using GNU section descriptions.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_UNINITIALIZED_DATA, align_of_characteristics};
use bald_pe_section_plan::SectionPlan;
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;
use bald_script_sections::{Command, SecCommand, Sections};
use rustc_hash::FxHashMap;
pub mod environment;
mod sort;

pub fn apply<'a>(
    objects: &'a [CoffObject<'a>],
    script: &'a Sections,
    plan: &mut SectionPlan<'a>,
    section_alignment: u64,
    image_base: u64,
) -> Result<()> {
    ensure!(
        script.regions().is_empty() && script.phdrs().is_empty(),
        "PE MEMORY/PHDRS scripts need address-region layout"
    );
    let mut claimed: Vec<Vec<bool>> = objects
        .iter()
        .map(|o| vec![false; o.sections.len()])
        .collect();
    let old = plan.placements.clone();
    let mut script_sequence = 0u32;
    for out in &mut plan.outsecs {
        out.size = 0;
        out.chars = 0;
        out.has_raw = false;
        out.align = 1;
    }
    let mut names = FxHashMap::default();
    plan.script_outputs = vec![None; script.commands().len()];
    for (index, command) in script.commands().iter().enumerate() {
        let Command::Output(output) = command else {
            continue;
        };
        let id = if let Some(&id) = plan
            .out_index
            .get(output.name.as_bytes())
            .filter(|_| script.inserts.is_empty() && !names.contains_key(output.name.as_bytes()))
        {
            id
        } else {
            let id = OutputSectionId::from_usize_unchecked(plan.outsecs.len());
            plan.outsecs.push(OutSec {
                name: output.name.as_bytes().to_vec(),
                chars: 0,
                align: 1,
                size: 0,
                rva: 0,
                file_off: 0,
                has_raw: false,
                initialized_size: None,
            });
            plan.out_index.entry(output.name.as_bytes()).or_insert(id);
            id
        };
        names.entry(output.name.as_bytes()).or_insert(id);
        plan.script_outputs[index] = Some(id);
    }
    let mut values = FxHashMap::default();
    values.insert(b"__section_alignment__".as_slice(), section_alignment);
    values.insert(b"__image_base__".as_slice(), image_base);
    for (index, command) in script.commands().iter().enumerate() {
        match command {
            Command::Assign(a) => {
                if !a.is_dot()
                    && let Ok(v) =
                        bald_script_expr::eval(&a.expr, &environment::Environment::new(0, &values))
                {
                    values.insert(a.name.as_bytes(), v);
                }
            }
            Command::Assert(..) => {}
            Command::Discard(specs) => {
                for (oi, object) in objects.iter().enumerate() {
                    for (si, _) in object.sections.iter().enumerate() {
                        if !claimed[oi][si]
                            && specs.iter().any(|spec| {
                                spec.matches(
                                    object.origin.source(&object.name),
                                    object.section_name_at(si),
                                    0,
                                )
                            })
                        {
                            claimed[oi][si] = true;
                            plan.placements[oi][si].dropped = true;
                        }
                    }
                }
            }
            Command::Output(output) => {
                let id = plan.script_outputs[index].unwrap();
                ensure!(
                    output.overlay.is_none()
                        && output.at.is_none()
                        && output.region.is_none()
                        && output.lma_region.is_none(),
                    "PE overlay and separate load addresses are not implemented"
                );
                let mut cursor = plan.outsecs[id.index()].size;

                if let Some(expr) = &output.align {
                    let a = bald_script_expr::eval(
                        expr,
                        &environment::Environment::new(cursor, &values),
                    )
                    .unwrap_or(1);
                    ensure!(a.is_power_of_two(), "invalid PE script alignment");
                    plan.outsecs[id.index()].align = plan.outsecs[id.index()].align.max(a);
                }
                let subalign = output
                    .subalign
                    .as_ref()
                    .map(|e| {
                        bald_script_expr::eval(e, &environment::Environment::new(cursor, &values))
                    })
                    .transpose()
                    .unwrap_or(None);
                let mut created = plan.outsecs[id.index()].chars != 0;
                for body in &output.body {
                    if !created && matches!(body, SecCommand::Assign(_) | SecCommand::Fill(_)) {
                        created = true;
                    }
                    match body {
                        // Dot is evaluated after image placement with resolved symbols.
                        SecCommand::Assign(a) if a.is_dot() => {
                            cursor += 1;
                        }
                        SecCommand::Assign(a) => {
                            if let Ok(v) = bald_script_expr::eval(
                                &a.expr,
                                &environment::Environment::new(cursor, &values),
                            ) {
                                values.insert(a.name.as_bytes(), v);
                            }
                        }
                        SecCommand::Data(data) => {
                            cursor = cursor
                                .checked_add(u64::from(data.size))
                                .context("PE script generated data overflows")?;
                            let out = &mut plan.outsecs[id.index()];
                            out.has_raw = true;
                            // Only data that creates the section supplies READONLY.
                            if out.chars == 0 {
                                out.chars = if created { 0xc0000000 } else { 0x40000000 };
                            }
                            created = true;
                        }
                        SecCommand::Fill(_) => {}
                        SecCommand::Input(spec) => {
                            let mut matched = Vec::new();
                            for (oi, object) in objects.iter().enumerate() {
                                for si in 0..object.sections.len() {
                                    if !old[oi][si].dropped
                                        && !claimed[oi][si]
                                        && spec.matches(
                                            object.origin.source(&object.name),
                                            object.section_name_at(si),
                                            0,
                                        )
                                    {
                                        matched.push((oi, si));
                                    }
                                }
                            }
                            sort::statement(objects, &mut matched, spec);
                            // The unwind terminator must follow every FDE, including archive inputs.
                            matched.sort_by_key(|&(oi, si)| {
                                let object = &objects[oi];
                                object.section_name_at(si) == b".eh_frame"
                                    && object
                                        .section_data(&object.sections[si])
                                        .starts_with(&[0, 0, 0, 0])
                            });
                            for (oi, si) in matched {
                                claimed[oi][si] = true;
                                let header = &objects[oi].sections[si];
                                let align = subalign.unwrap_or_else(|| {
                                    align_of_characteristics(header.characteristics)
                                });
                                ensure!(align.is_power_of_two(), "invalid PE input alignment");
                                cursor = environment::align(cursor, align)?;
                                let p = &mut plan.placements[oi][si];
                                p.out = id;
                                p.off = cursor;
                                p.script_sequence = script_sequence;
                                script_sequence = script_sequence.checked_add(1).context("too many script inputs")?;
                                cursor = cursor
                                    .checked_add(u64::from(
                                        header.size_of_raw_data.max(header.virtual_size),
                                    ))
                                    .context("PE script section size overflows")?;
                                let out = &mut plan.outsecs[id.index()];
                                out.align = out.align.max(align);
                                if out.chars & 0xe0 == 0 && header.characteristics & 0x80000000 == 0
                                {
                                    out.chars &= !0x80000000;
                                }
                                created = true;
                                out.chars |= header.characteristics & 0xff0000e0;
                                out.has_raw |=
                                    header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                                        && header.size_of_raw_data != 0;
                            }
                        }
                    }
                }
                let out = &mut plan.outsecs[id.index()];
                out.size = cursor;
                if output.readonly {
                    out.chars &= !0x80000000;
                }
                // BFD's PE NOLOAD debug sections retain their contents and lose
                // their load flag. Actual BSS already has no raw contributions.
                if output.noload {
                    out.chars |= 0x02000000;
                }
            }
        }
    }
    // Orphans retain the built-in contribution ordering (including CRT and
    // unwind terminators), after the explicit contributions of their output.
    for &(input, _, _) in &plan.contribution_order {
        let oi = input.object().index();
        let si = input.section().index();
        if claimed[oi][si] || old[oi][si].dropped {
            continue;
        }
        let header = &objects[oi].sections[si];
        let p = &mut plan.placements[oi][si];
        let out = &mut plan.outsecs[p.out.index()];
        let align = align_of_characteristics(header.characteristics);
        p.off = environment::align(out.size, align)?;
        out.size = p.off + u64::from(header.size_of_raw_data.max(header.virtual_size));
        out.align = out.align.max(align);
        out.chars |= header.characteristics & 0xff0000e0;
        out.has_raw |= header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
            && header.size_of_raw_data != 0;
    }
    for out in &mut plan.outsecs {
        finish_flags(out);
    }
    if !script
        .commands()
        .iter()
        .filter_map(Command::output)
        .any(|o| o.name.as_bytes() == b".idata")
    {
        plan.traditional_import = bald_pe_section_placement::traditional_import(
            objects,
            &plan.out_index,
            &mut plan.outsecs,
            &mut plan.placements,
        )?;
        return Ok(());
    }
    plan.traditional_import = None;
    if let Some(&id) = plan.out_index.get(b".idata".as_slice()) {
        let mut descriptors = None;
        let mut descriptor_end = 0;
        let mut iat = None;
        let mut iat_end = 0;
        for (oi, object) in objects.iter().enumerate() {
            for (si, header) in object.sections.iter().enumerate() {
                let p = plan.placements[oi][si];
                if p.dropped || p.out != id {
                    continue;
                }
                let end = p.off + u64::from(header.size_of_raw_data);
                match object.section_name_at(si) {
                    b".idata$2" => {
                        descriptors = Some(descriptors.map_or(p.off, |v: u64| v.min(p.off)));
                        descriptor_end = descriptor_end.max(end);
                    }
                    b".idata$5" => {
                        iat = Some(iat.map_or(p.off, |v: u64| v.min(p.off)));
                        iat_end = iat_end.max(end);
                    }
                    _ => {}
                }
            }
        }
        if let (Some(dir_off), Some(iat_off)) = (descriptors, iat) {
            ensure!(
                descriptor_end + 20 <= plan.outsecs[id.index()].size,
                "PE script omitted the import directory terminator"
            );
            plan.traditional_import = Some(bald_pe_write_plan::TraditionalImportPlan {
                out: id,
                dir_off,
                dir_size: descriptor_end + 20 - dir_off,
                iat_off,
                iat_size: iat_end - iat_off,
            });
        }
    }
    Ok(())
}

// BFD selects the content kind after combining every contribution.
fn finish_flags(out: &mut OutSec) {
    if out.has_raw {
        out.chars &= !IMAGE_SCN_CNT_UNINITIALIZED_DATA;
    } else if out.size != 0 && out.chars == 0 {
        out.chars = 0xc0000080;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn script_storage_permissions_and_mixed_contents() {
        let mut out = OutSec {
            name: b".heap".to_vec(),
            chars: 0,
            align: 1,
            size: 8192,
            rva: 0,
            file_off: 0,
            has_raw: false,
            initialized_size: None,
        };
        finish_flags(&mut out);
        assert_eq!(out.chars, 0xc0000080);
        for (flags, expected) in [
            (0xc00000c0, 0xc0000040),
            (0xe00000a0, 0xe0000020),
            (0x40000000, 0x40000000),
        ] {
            out.chars = flags;
            out.has_raw = true;
            finish_flags(&mut out);
            assert_eq!(out.chars, expected);
        }
    }
}
