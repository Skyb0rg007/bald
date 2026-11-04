use crate::{
    Assignment,
    environment::{Environment, Value},
};
use anyhow::{Context, Result, ensure};
use bald_coff::CoffObject;
use bald_pe_image_layout::symbols::Symbols;
use bald_pe_write_plan::PeOptions;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_types::OutputSectionId;
use bald_script_env::{BaseEnv, SectionRef};
use bald_script_expr::{
    Assign,
    eval::{SymbolSection, eval_data, eval_dot, eval_in_section},
};
use bald_script_sections::{Command, SecCommand};
use rustc_hash::{FxHashMap, FxHashSet};
pub struct Program<'a> {
    pub assignments: Vec<Assignment<'a>>,
    pub starts: Vec<(OutputSectionId, u64)>,
    pub tables: Vec<(usize, OutputSectionId, u64, u64)>,
    pub offsets: Vec<(usize, usize, u64)>,
    pub sizes: FxHashMap<OutputSectionId, (u64, u64)>,
    pub data: Vec<(OutputSectionId, u64, Vec<u8>)>,
}
pub fn run<'a>(
    p: &Prepared<'_>,
    objects: &[CoffObject<'_>],
    opts: &'a PeOptions,
    symbols: Option<&Symbols<'_>>,
    headers: u64,
    strict: bool,
) -> Result<Program<'a>> {
    let script = opts.script_sections.as_ref().context("missing PE script")?;
    let mut script_names = FxHashSet::default();
    for command in script.commands() {
        match command {
            Command::Assign(a) => {
                script_names.insert(a.name.as_bytes());
            }
            Command::Output(o) => {
                for body in &o.body {
                    if let SecCommand::Assign(a) = body {
                        script_names.insert(a.name.as_bytes());
                    }
                }
            }
            Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    let mut initial_defined = FxHashSet::default();
    if let Some(symbols) = symbols {
        for name in symbols.absolutes.keys() {
            if !script_names.contains(name) {
                initial_defined.insert(name.to_vec());
            }
        }
    }
    for object in objects {
        for symbol in &object.symbols {
            if symbol.storage_class == 2 && symbol.section_number != 0 {
                initial_defined.insert(object.symbol_name(symbol).to_vec());
            }
        }
    }
    let mut references: FxHashSet<_> = script.value_refs().into_iter().collect();
    for output in script.commands().iter().filter_map(Command::output) {
        let mut extra = Vec::new();
        for expr in output.subalign.iter().chain(output.type_expression.as_deref()) {
            expr.value_refs(&mut extra);
        }
        references.extend(extra);
    }
    let mut values = FxHashMap::default();
    let limit = script.commands().len()
        + script.commands().iter().filter_map(Command::output).map(|o| o.body.len()).sum::<usize>()
        + 2;
    // Without assignments, no script-defined values can change between walks.
    // Validate immediately rather than replaying an identical strict pass.
    let mut settled = script_names.is_empty();
    let mut live = if p.script_outputs.iter().any(Option::is_some) { vec![false; p.outsecs.len()] } else { Vec::new() };
    if !live.is_empty() {
        for id in &p.order {
            live[id.index()] = true;
        }
    }
    for pass in 0..limit {
        let previous = values.clone();
        let mut defined = initial_defined.clone();
        let final_pass = pass == limit - 1;
        let mut program = Program {
            assignments: Vec::new(),
            starts: Vec::new(),
            data: Vec::new(),
            offsets: Vec::new(),
            tables: Vec::new(),
            sizes: FxHashMap::default(),
        };
        let mut dot = if script.default_precedes { 0 } else { opts.image_base + headers };
        let mut image_dot = opts.image_base + headers;
        let mut current = None;
        let mut claimed: Vec<Vec<bool>> = objects.iter().map(|o| vec![false; o.sections.len()]).collect();
        let mut synthetic_claimed = [false; 4];
        let mut cursors = FxHashMap::default();
        for command in crate::statements::ordered(p, script) {
            let (command_index, command) = match command {
                Ok(command) => command,
                Err(id) => {
                    let section = &p.outsecs[id.index()];
                    let address = bald_pe_script_plan::environment::align(
                        if script.default_precedes { image_dot } else { dot },
                        p.sect_align.max(section.align),
                    )?;
                    program.starts.push((id, address));
                    // Default sections advance the image cursor, not the outer statement list.
                    image_dot = address + section.size;
                    if !script.default_precedes {
                        dot = image_dot;
                        current = Some(id);
                    }
                    continue;
                }
            };
            let env = Environment {
                defined: &defined,
                dot,
                current,
                base: opts.image_base,
                headers,
                prepared: p,
                symbols,
                values: &values,
            };
            match command {
                Command::Assign(a) if a.is_dot() => {
                    if let Ok((value, _)) = eval_dot(&a.expr, &env, None) {
                        dot = value;
                        current = None;
                    } else if strict && (settled || final_pass) {
                        bald_script_expr::eval(&a.expr, &env)?;
                    }
                }
                Command::Assign(a) => {
                    if let Some(value) =
                        assign(a, &env, None, objects, &references, strict && (settled || final_pass), &mut program)?
                    {
                        values.insert(a.name.as_bytes().to_vec(), value);
                        defined.insert(a.name.as_bytes().to_vec());
                    }
                }
                Command::Assert(expr, message) => {
                    if strict && (settled || final_pass) {
                        ensure!(
                            bald_script_expr::eval(expr, &env)? != 0,
                            "PE script assertion: {}",
                            String::from_utf8_lossy(message.as_bytes())
                        );
                    }
                }
                Command::Discard(_) => {}
                Command::Output(output) => {
                    let Some(id) = p.script_outputs[command_index] else {
                        continue;
                    };
                    if !live[id.index()] {
                        continue;
                    }
                    let section = &p.outsecs[id.index()];
                    let mixed_import = matches!(p.idata_section, Some(bald_pe_write_prepare::IdataSection::Mixed(owner)) if owner == id);
                    let repeated = cursors.contains_key(&id);
                    let alignment = output
                        .align
                        .as_ref()
                        .map(|e| bald_script_expr::eval(e, &env))
                        .transpose()?
                        .unwrap_or(section.align);
                    ensure!(alignment.is_power_of_two(), "invalid PE script alignment");
                    let value = output.addr.as_ref().map(|e| bald_script_expr::eval(e, &env)).transpose()?;
                    let address = if repeated {
                        opts.image_base + section.rva
                    } else if let Some(value) = value {
                        bald_pe_script_plan::environment::align(value, p.sect_align)?
                    } else {
                        bald_pe_script_plan::environment::align(
                            if script.default_precedes { dot.max(image_dot) } else { dot },
                            p.sect_align.max(alignment),
                        )?
                    };
                    if !repeated {
                        program.starts.push((id, address));
                    }
                    let start = opts.image_base + section.rva;
                    let mut cursor = cursors.get(&id).copied().unwrap_or(0);
                    let mut fill = output.fill.as_ref().map_or_else(
                        || {
                            if section.chars & 0x20 != 0 {
                                if opts.machine == 0xaa64 { vec![0x1f, 0x20, 0x03, 0xd5] } else { vec![0x90] }
                            } else {
                                vec![0]
                            }
                        },
                        |f| f.bytes.clone(),
                    );
                    for body in &output.body {
                        let env = Environment {
                            defined: &defined,
                            dot: start + cursor,
                            current: Some(id),
                            base: opts.image_base,
                            headers,
                            prepared: p,
                            symbols,
                            values: &values,
                        };
                        let context = SectionRef::Output(id.index() as u32);
                        match body {
                            SecCommand::Assign(a) if a.is_dot() => match eval_dot(&a.expr, &env, Some(&context)) {
                                Ok((next, _)) => {
                                    let next =
                                        next.checked_sub(start).context("PE script dot is before section start")?;
                                    ensure!(next >= cursor, "PE script dot exceeds planned section storage");
                                    if strict {
                                        padding(&mut program, id, cursor, next, &fill);
                                    }
                                    cursor = next;
                                }
                                Err(error) if strict && (settled || final_pass) => {
                                    return Err(error.into());
                                }
                                Err(_) => {}
                            },
                            SecCommand::Assign(a) => {
                                if let Some(value) = assign(
                                    a,
                                    &env,
                                    Some(&context),
                                    objects,
                                    &references,
                                    strict && (settled || final_pass),
                                    &mut program,
                                )? {
                                    values.insert(a.name.as_bytes().to_vec(), value);
                                    defined.insert(a.name.as_bytes().to_vec());
                                }
                            }
                            SecCommand::Fill(pattern) => fill = pattern.bytes.clone(),
                            SecCommand::Data(data) => {
                                match eval_data(&data.expr, &env) {
                                    Ok(value) => program.data.push((
                                        id,
                                        cursor,
                                        value.to_le_bytes()[..usize::from(data.size)].to_vec(),
                                    )),
                                    Err(error) if strict && (settled || final_pass) => {
                                        return Err(error.into());
                                    }
                                    Err(_) => {}
                                }
                                cursor += u64::from(data.size);
                            }
                            SecCommand::Input(spec) => {
                                let mut end = cursor;
                                let subalign =
                                    output.subalign.as_ref().map(|e| bald_script_expr::eval(e, &env)).transpose()?;
                                let mut ranges = Vec::new();
                                for (oi, object) in objects.iter().enumerate() {
                                    for (si, header) in object.sections.iter().enumerate() {
                                        let pl = p.placements[oi][si];
                                        if claimed[oi][si]
                                            || pl.dropped
                                            || pl.out != id
                                            || !spec.matches(
                                                object.origin.source(&object.name),
                                                object.section_name_at(si),
                                                0,
                                            )
                                        {
                                            continue;
                                        }
                                        claimed[oi][si] = true;
                                        ranges.push((
                                            pl.script_sequence,
                                            oi,
                                            si,
                                            u64::from(header.size_of_raw_data.max(header.virtual_size)),
                                        ));
                                    }
                                }
                                ranges.sort_unstable();
                                let mut packed = Vec::new();
                                for (_, oi, si, size) in ranges {
                                    let alignment = subalign.unwrap_or_else(|| {
                                        bald_coff_types::align_of_characteristics(
                                            objects[oi].sections[si].characteristics,
                                        )
                                    });
                                    // Import planning has inserted the implied descriptors and
                                    // IAT beside native .idata$N members. Their merged offsets
                                    // already include those gaps; compacting them drops imports.
                                    let next = if mixed_import {
                                        p.placements[oi][si].off
                                    } else {
                                        bald_pe_script_plan::environment::align(start + end, alignment)? - start
                                    };
                                    program.offsets.push((oi, si, next));
                                    packed.push((next, next + size));
                                    end = next + size;
                                }
                                let mut ranges = packed;
                                if mixed_import {
                                    if spec.matches("<linker>".into(), b".idata$2", 0) {
                                        ranges.extend(p.idata_plan.descriptor_ranges());
                                    }
                                    if spec.matches("<linker>".into(), b".idata$5", 0) {
                                        ranges
                                            .push((p.idata_plan.iat_off, p.idata_plan.iat_off + p.idata_plan.iat_size));
                                    }
                                }
                                let tables = [
                                    p.runtime_pseudo_reloc.map(|t| (b".rdata_runtime_pseudo_reloc".as_slice(), t)),
                                    p.edata_idx
                                        .zip(p.edata_plan.as_ref())
                                        .map(|(id, plan)| (b".edata".as_slice(), (id, p.edata_offset, plan.size))),
                                    p.script_reloc.map(|t| (b".reloc".as_slice(), t)),
                                    bald_pe_script_synthetic::debug_table(p, opts)
                                        .map(|(name, id, off, size)| (name, (id, off, size))),
                                ];
                                for (ti, table) in tables.into_iter().enumerate() {
                                    if let Some((name, (owner, off, size))) = table
                                        && owner == id
                                        && !synthetic_claimed[ti]
                                        && spec.matches("<linker>".into(), name, 0)
                                    {
                                        synthetic_claimed[ti] = true;
                                        let next = bald_pe_script_plan::environment::align(start + end, 4)? - start;
                                        program.tables.push((ti, id, next, size));
                                        ranges.push((next, next + size));
                                        end = next + size;
                                        let _ = off;
                                    }
                                }
                                ranges.sort_unstable();
                                end = cursor;
                                for (off, finish) in ranges {
                                    if off > end && strict {
                                        padding(&mut program, id, end, off, &fill);
                                    }
                                    end = end.max(finish);
                                }
                                if spec.common && p.common_out == Some(id) {
                                    end = end
                                        .max(p.common_spans.iter().map(|(off, size)| off + size).max().unwrap_or(end));
                                }
                                cursor = end;
                            }
                        }
                    }
                    let mut size = cursor;
                    if mixed_import {
                        // Lookup tables and strings occupy the merged tail after native input.
                        size = size.max(p.idata_plan.size);
                    }
                    for (oi, object) in objects.iter().enumerate() {
                        for (si, h) in object.sections.iter().enumerate() {
                            let pl = p.placements[oi][si];
                            if !claimed[oi][si] && !pl.dropped && pl.out == id {
                                size = size.max(pl.off + u64::from(h.size_of_raw_data.max(h.virtual_size)));
                            }
                        }
                    }
                    if p.common_out == Some(id) {
                        size = size.max(p.common_spans.iter().map(|(o, s)| o + s).max().unwrap_or(0));
                    }
                    program.sizes.insert(id, (size, alignment));
                    cursors.insert(id, cursor);
                    dot = if repeated { dot.max(address + size) } else { address + size };
                    current = Some(id);
                }
            }
        }
        if values == previous {
            if strict && !settled {
                settled = true;
                continue;
            }
            return Ok(program);
        }
        if final_pass {
            anyhow::bail!("PE script assignments do not converge")
        }
    }
    unreachable!("finite PE script evaluation")
}
fn assign<'a>(
    a: &'a Assign,
    env: &Environment<'_, '_>,
    section: Option<&SectionRef>,
    objects: &[CoffObject<'_>],
    references: &FxHashSet<&[u8]>,
    strict: bool,
    program: &mut Program<'a>,
) -> Result<Option<Value>> {
    if a.provide
        && (env.symbol(a.name.as_bytes()).is_some() && !env.values.contains_key(a.name.as_bytes())
            || !(references.contains(a.name.as_bytes())
                || objects
                    .iter()
                    .any(|o| o.symbols.iter().any(|s| s.section_number == 0 && o.symbol_name(s) == a.name.as_bytes()))))
    {
        return Ok(None);
    }
    let (value, kind) = match eval_in_section(&a.expr, env, section) {
        Ok(result) => result,
        Err(error) if strict => return Err(error.into()),
        Err(_) => return Ok(None),
    };
    let out = match kind {
        SymbolSection::Absolute => None,
        SymbolSection::Dot => env.current.or_else(|| {
            // A top-level dot assignment can precede the first output or
            // move into the gap before another. Retain its section provenance
            // so PE address fields receive base relocations.
            env.prepared
                .order
                .iter()
                .copied()
                .find(|id| {
                    let section = &env.prepared.outsecs[id.index()];
                    let start = env.base + section.rva;
                    value >= start && value < start + section.size
                })
                .or_else(|| {
                    env.prepared
                        .order
                        .iter()
                        .copied()
                        .find(|id| env.base + env.prepared.outsecs[id.index()].rva >= value)
                })
        }),
        SymbolSection::DotIn(SectionRef::Output(id))
        | SymbolSection::BodyDot(SectionRef::Output(id))
        | SymbolSection::Section(SectionRef::Output(id))
        | SymbolSection::Input(SectionRef::Output(id)) => Some(OutputSectionId::from_usize_unchecked(id as usize)),
        SymbolSection::DotIn(SectionRef::Name(name))
        | SymbolSection::BodyDot(SectionRef::Name(name))
        | SymbolSection::Section(SectionRef::Name(name))
        | SymbolSection::Input(SectionRef::Name(name)) => env.prepared.out_index.get(name.as_bytes()).copied(),
        SymbolSection::DotIn(_) | SymbolSection::Section(_) | SymbolSection::BodyDot(_) | SymbolSection::Input(_) => {
            None
        }
    };
    program.assignments.push(Assignment { name: a.name.as_bytes(), value, out, provide: a.provide });
    Ok(Some(Value { value, out }))
}
fn padding(program: &mut Program<'_>, out: OutputSectionId, start: u64, end: u64, fill: &[u8]) {
    if end > start && !fill.is_empty() {
        program.data.push((out, start, (0..end - start).map(|i| fill[i as usize % fill.len()]).collect()));
    }
}
