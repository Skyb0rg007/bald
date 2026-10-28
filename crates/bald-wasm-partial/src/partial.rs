//! LLVM relocatable link coordination.
use anyhow::{Result, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_metadata::metadata::display_name;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
pub fn link<'a>(
    opts: &Options,
    objects: &[Object<'a>],
    active: &[bool],
    defs: &bald_wasm_definitions::definitions::Definitions<'a>,
    roots: &[String],
) -> Result<bald_wasm_output::output::Linked> {
    if opts.cooperative_threading {
        for (object, _) in objects.iter().zip(active).filter(|(_, live)| **live) {
            ensure!(
                !object.symbols.iter().any(|s| s.kind == 2
                    && s.undefined()
                    && s.name == "__stack_pointer"
                    && object
                        .globals
                        .get(s.index as usize)
                        .is_some_and(|g| g.module == "env")),
                "{}: object file uses globals for thread context, but --cooperative-threading was specified",
                member(&object.name)
            );
        }
    }
    check_position_independence(opts, objects, active, defs)?;
    let plan = bald_wasm_partial_plan::plan(opts, objects, active, defs)?;
    let placed = if opts.record_patch {
        use bald_wasm_incr_snapshot::record::{Spot, place_mapped};
        let (_, addresses, _) = plan.data_layout.addresses(objects)?;
        let positions: std::collections::HashMap<_, _> = plan
            .functions
            .iter()
            .enumerate()
            .map(|(i, &key)| (key, i as u32))
            .collect();
        Some(
            objects
                .iter()
                .enumerate()
                .filter(|&(oi, _)| active[oi])
                .map(|(oi, object)| {
                    place_mapped(
                        object,
                        opts,
                        |ci| positions.get(&(oi, ci)).copied(),
                        |di| {
                            addresses
                                .get(&(oi, di))
                                .copied()
                                .map_or(Spot::Fixed, Spot::Address)
                        },
                        |element, index| {
                            if element {
                                plan.element_ids.get(&(oi, index)).copied()
                            } else {
                                plan.data_layout.ids.get(&(oi, index)).copied()
                            }
                        },
                        bald_wasm_incr_state::offsets::binder_partial(
                            objects,
                            oi,
                            &positions,
                            &plan.code_locations,
                            |r| plan.resolution.resolve(objects, r),
                        ),
                        // Positions come from retained relocation tables; these
                        // references never rewrite a partial output's raw bytes.
                        |custom| {
                            (!custom.chunk.discarded && opts.keep_custom(&custom.name)).then_some(0)
                        },
                    )
                })
                .collect(),
        )
    } else {
        None
    };
    let mut linked = bald_wasm_output::output::Linked::new(bald_wasm_partial_emit::emit(
        opts, objects, active, roots, plan,
    )?);
    linked.placed = placed;
    Ok(linked)
}

/// As in wasm-ld, `-r --shared` admits no absolute table index or memory
/// address, and `-r --unresolved-symbols=import-dynamic` none against an
/// undefined symbol, which the loader would supply. wasm-ld scans each
/// object's functions, then its data.
fn check_position_independence(
    opts: &Options,
    objects: &[Object<'_>],
    active: &[bool],
    defs: &bald_wasm_definitions::definitions::Definitions<'_>,
) -> Result<()> {
    if !(opts.shared || opts.import_dynamic) {
        return Ok(());
    }
    let mut errors = Vec::new();
    for (object, _) in objects.iter().zip(active).filter(|(_, active)| **active) {
        for chunk in object
            .code
            .iter()
            .chain(&object.data)
            .filter(|c| !c.discarded)
        {
            for rel in object.relocs(chunk) {
                let kind = match rel.kind {
                    1 => "TABLE_INDEX_SLEB",
                    3 => "MEMORY_ADDR_LEB",
                    4 => "MEMORY_ADDR_SLEB",
                    14 => "MEMORY_ADDR_LEB64",
                    15 => "MEMORY_ADDR_SLEB64",
                    18 => "TABLE_INDEX_SLEB64",
                    _ => continue,
                };
                let symbol = &object.symbols[rel.index()];
                let undefined = symbol.undefined()
                    && (defs.get(symbol.name))
                        .is_none_or(|&(o, s)| objects[o].symbols[s].undefined());
                if opts.shared || undefined {
                    errors.push(format!(
                        "{}: relocation R_WASM_{kind} cannot be used against symbol `{}`; \
                         recompile with -fPIC",
                        member(&object.name),
                        display_name(symbol.name, opts.demangle)
                    ));
                }
            }
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}
