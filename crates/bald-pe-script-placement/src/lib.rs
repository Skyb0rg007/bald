//! GNU PE INSERT fragments over existing output sections.
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_pe_image_layout::symbols::Symbols;
use bald_pe_write_plan::{Def, PeOptions};
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand};
use bald_script_sort_kind::{FileSort, SortKind};

pub struct Boundary<'a> {
    name: &'a [u8],
    out: OutputSectionId,
    offset: u64,
    provide: bool,
}

pub fn place<'a>(
    prepared: &mut Prepared<'_>,
    objects: &[CoffObject<'_>],
    opts: &'a PeOptions,
) -> Result<Vec<Boundary<'a>>> {
    let Some(script) = &opts.script_sections else {
        return Ok(Vec::new());
    };
    if bald_pe_input_policy::empty_fragment(script, objects).is_ok() {
        return Ok(Vec::new());
    }
    ensure!(opts.gnu_ld, "PE placement scripts require GNU ld mode");
    ensure!(
        !opts.icf.enabled(),
        "PE placement scripts with ICF are not implemented"
    );
    ensure!(
        script.regions().is_empty() && script.phdrs().is_empty(),
        "PE script MEMORY and PHDRS placement is not implemented"
    );
    ensure!(
        !script.inserts.is_empty(),
        "PE replacement script placement is not implemented"
    );
    let mut boundaries = Vec::new();
    let mut moved = Vec::new();
    for command in script.commands() {
        let Command::Output(output) = command else {
            anyhow::bail!("PE INSERT requires output-section descriptions");
        };
        ensure!(
            !output.noload
                && !output.nonalloc
                && !output.readonly
                && output.sh_type.is_none()
                && output.type_expression.is_none()
                && output.subalign.is_none()
                && output.at.is_none()
                && output.region.is_none()
                && output.lma_region.is_none()
                && output.fill.is_none()
                && output.phdrs.is_empty()
                && output.only_if_write.is_none()
                && output.overlay.is_none()
                && !output.align_with_input
                && !output.raw_contents
                && !output.special
                && !output.overwrite
                && !output.class_reference,
            "PE INSERT output attributes are not implemented"
        );
        let id = *prepared
            .out_index
            .get(output.name.as_bytes())
            .context("PE INSERT must describe an existing output section")?;
        ensure!(!moved.contains(&id), "duplicate PE INSERT output section");
        let section = &prepared.outsecs[id.index()];
        let env = Alignment {
            section_alignment: prepared.sect_align,
        };
        for expr in output.alignments() {
            let alignment = bald_script_expr::eval(expr, &env)?;
            ensure!(
                alignment <= prepared.sect_align && alignment.is_power_of_two(),
                "PE INSERT alignment exceeds image section alignment"
            );
        }
        ensure!(
            !output.has_fixed_addr(),
            "PE INSERT explicit addresses are not implemented"
        );
        let mut seen = vec![Vec::new(); objects.len()];
        let mut cursor = 0;
        for body in &output.body {
            match body {
                SecCommand::Assign(assign) => {
                    ensure!(
                        !assign.is_dot() && assign.expr == Expr::Dot,
                        "PE INSERT assignments currently require symbol = ."
                    );
                    if assign.provide
                        && !objects.iter().any(|object| {
                            object.symbols.iter().any(|symbol| {
                                symbol.section_number == 0
                                    && object.symbol_name(symbol) == assign.name.as_bytes()
                            })
                        })
                    {
                        continue;
                    }
                    boundaries.push(Boundary {
                        name: assign.name.as_bytes(),
                        out: id,
                        offset: cursor,
                        provide: assign.provide,
                    });
                }
                SecCommand::Input(spec) => {
                    ensure!(
                        !spec.common && spec.want_flags == 0 && spec.reject_flags == 0,
                        "PE INSERT COMMON and flag selectors are not implemented"
                    );
                    ensure!(
                        spec.sort == SortKind::None
                            && spec.file_sort == FileSort::None
                            && spec
                                .pattern_sorts
                                .iter()
                                .all(|(sort, _)| *sort == SortKind::None),
                        "PE INSERT sorted input rules are not implemented"
                    );
                    let mut matches = Vec::new();
                    for pattern in &spec.sections {
                        for (oi, object) in objects.iter().enumerate() {
                            for (si, header) in object.sections.iter().enumerate() {
                                let placement = prepared.placements[oi][si];
                                if placement.dropped
                                    || !spec.matches_file(object.name.as_str())
                                    || !pattern.matches(object.section_name_at(si))
                                    || !spec.matches(
                                        object.name.as_str().into(),
                                        object.section_name_at(si),
                                        0,
                                    )
                                {
                                    continue;
                                }
                                ensure!(
                                    placement.out == id,
                                    "PE INSERT renaming input sections is not implemented"
                                );
                                if seen[oi].contains(&si) {
                                    continue;
                                }
                                seen[oi].push(si);
                                matches.push((
                                    placement.off,
                                    u64::from(header.size_of_raw_data.max(header.virtual_size)),
                                ));
                            }
                        }
                    }
                    for (offset, size) in matches {
                        ensure!(
                            offset >= cursor,
                            "PE INSERT input ordering differs from the output layout"
                        );
                        cursor = offset
                            .checked_add(size)
                            .context("PE INSERT section size overflow")?;
                    }
                }
                SecCommand::Data(_) | SecCommand::Fill(_) => {
                    anyhow::bail!("PE INSERT generated data is not implemented")
                }
            }
        }
        for (oi, object) in objects.iter().enumerate() {
            for si in 0..object.sections.len() {
                let p = prepared.placements[oi][si];
                ensure!(
                    p.dropped || p.out != id || seen[oi].contains(&si),
                    "PE INSERT must select every contribution to its output section"
                );
            }
        }
        ensure!(
            cursor == section.size,
            "PE INSERT cannot reposition generated output data"
        );
        moved.push(id);
    }
    // Resolve each anchor before removing the moved sections. A missing anchor
    // must be an error, rather than silently appending the fragment.
    for (insert, range) in script.insert_groups() {
        let anchor = *prepared
            .out_index
            .get(insert.section.as_bytes())
            .context("PE INSERT anchor section does not exist")?;
        let group: Vec<_> = range
            .filter_map(|i| script.commands()[i].output())
            .filter_map(|o| prepared.out_index.get(o.name.as_bytes()).copied())
            .collect();
        ensure!(
            !group.contains(&anchor),
            "PE INSERT cannot anchor a section to itself"
        );
        prepared.order.retain(|id| !group.contains(id));
        let position = prepared
            .order
            .iter()
            .position(|&id| id == anchor)
            .context("PE INSERT anchor is not emitted")?;
        prepared.order.splice(
            position + usize::from(insert.after)..position + usize::from(insert.after),
            group,
        );
    }
    Ok(boundaries)
}

struct Alignment {
    section_alignment: u64,
}
impl bald_script_env::BaseEnv for Alignment {
    fn dot(&self) -> u64 {
        0
    }
    fn section(&self, _: &[u8]) -> Option<(u64, u64)> {
        None
    }
    fn headers_size(&self) -> u64 {
        0
    }
    fn max_page_size(&self) -> u64 {
        self.section_alignment
    }
    fn common_page_size(&self) -> u64 {
        self.section_alignment
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        (name == b"__section_alignment__").then_some(self.section_alignment)
    }
}

pub fn define<'a>(symbols: &mut Symbols<'a>, prepared: &Prepared<'_>, boundaries: &[Boundary<'a>]) {
    for boundary in boundaries {
        if boundary.provide
            && (symbols.definitions.contains_key(boundary.name)
                || symbols.absolutes.contains_key(boundary.name))
        {
            continue;
        }
        symbols.absolutes.remove(boundary.name);
        symbols.unresolved.remove(boundary.name);
        symbols.replace_definition(
            boundary.name,
            Def::synthetic(
                prepared.outsecs[boundary.out.index()].rva + boundary.offset,
                boundary.out,
            ),
        );
    }
}
