//! A linker script in a relocatable (`-r`) link. GNU ld walks the script
//! there as it does for an executable: each section the script describes
//! takes the location counter's address (an orphan takes 0, and the walk
//! goes on from its end), its body's `. = ALIGN(...)` is measured against
//! that address, and the script's symbols are defined in the output.

use anyhow::Result;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_order::{anchors, fed_sections, order_keys};
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs, ScriptSymbols};
use bald_resolve_types::{Definition, Resolution};
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use bald_script_symbol_types::snapshots::SectionSnapshot;
use rustc_hash::{FxHashMap, FxHashSet};

/// What the script assigned: each symbol's address, and the section ld
/// gives it.
pub struct Symbols {
    pub type_choices: Option<Box<bald_script_type_choices::Choices>>,
    pub memory_cursor: u64,
    pub warnings: Vec<String>,
    pub values: FxHashMap<Vec<u8>, u64>,
    pub sections: FxHashMap<Vec<u8>, SymbolSection>,
    pub note_offsets: Vec<(OutputSectionId, u64, u64)>,
}

impl Symbols {
    pub fn apply_types(
        &self,
        script: Option<&Sections>,
        files: &[bald_input_types::FileRef<'_>],
        resolution: &mut Resolution<'_>,
    ) {
        if let (Some(script), Some(choices)) = (script, self.type_choices.as_deref()) {
            bald_script_symbol_types::apply_choices(script, files, resolution, choices);
        }
    }

    pub fn view(&self) -> ScriptSymbols<'_> {
        ScriptSymbols {
            values: &self.values,
            sections: &self.sections,
        }
    }
}

/// Address the output sections of `bin` as ld's `-r` walk does, replay the
/// script's section bodies there, and evaluate its symbols. Values are
/// retained at expression width; symbol publication narrows ELF32 fields.
pub fn assign_reusing(
    sc: &Sections,
    bin: &mut Bin<'_>,
    resolution: &Resolution<'_>,
    files: &[bald_input_types::FileRef<'_>],
    arch: bald_elf_types::Arch,
    reuse: Option<&bald_relink_reuse::Session>,
    early_defined: Option<&Vec<bald_script_early::Defined>>,
) -> Result<Symbols> {
    let page = arch.default_max_page_size();
    // A PROVIDE takes effect where something referenced the name and
    // nothing else defined it.
    let provided: FxHashSet<_> = sc
        .effective_assignments()
        .filter(|a| {
            a.provide
                && if sc.lld {
                    resolution.active_provide(a.name.as_bytes())
                } else {
                    resolution
                        .lookup(a.name.as_bytes())
                        .is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
                }
        })
        .map(|a| a.id)
        .collect();
    let provided = &provided;
    let outsecs = &mut bin.outsecs.secs;
    let linker_made: Vec<_> = bald_layout_bin_script::linker_made(outsecs)
        .into_iter()
        .filter(|input| input.size != 0)
        .collect();
    for plan in &mut bin.script_plans {
        bald_layout_script_types::partial_noload_array(plan, &mut outsecs[plan.out_sec]);
        if plan
            .items
            .iter()
            .any(|item| matches!(item, bald_layout_script_types::ScriptItem::Synthetic { .. }))
        {
            bald_layout_bin_script::apply_backend_inputs(
                plan,
                &linker_made,
                outsecs,
                sc,
                (true, sc.lld),
            );
        }
        if plan.name_derived_note()
            && bald_layout_script_types::restore_script_only_note_type(
                plan,
                &mut outsecs[plan.out_sec],
                &linker_made,
            )
            && plan.noload()
        {
            plan.zero_contents = true;
        }
    }
    if bin.metadata.riscv_attributes.is_some() {
        bald_layout_script_pass::initialize_attribute_hosts(
            &mut bin.script_plans,
            outsecs,
            &[],
            Some(sc),
        )?;
    }
    let hidden = if bin.metadata.gnu_property.is_none()
        && bin
            .script_plans
            .first()
            .is_some_and(|plan| plan.property_input_available())
    {
        hide_absent_property_plans(sc, &mut bin.script_plans, outsecs)
    } else {
        FxHashSet::default()
    };
    let fed = fed_sections(outsecs, &bin.placements);
    let mut order: Vec<OutputSectionId> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    if !hidden.is_empty() {
        order.retain(|section| !hidden.contains(section));
    }
    let anchors = if sc.lld && sc.insert().is_none() {
        bald_layout_script_order::relocatable_order(sc, outsecs, &mut order)
    } else {
        let keys = order_keys(arch, sc, outsecs, &fed, sc.lld, &[]);
        order.sort_by_key(|section| keys[section.index()]);
        anchors(&keys)
    };
    bald_layout_script_order::drop_absorbed(sc, outsecs, &fed, &mut order);
    let dots: FxHashMap<_, _> = bin
        .script_aux
        .dots()
        .iter()
        .map(|d| (d.assignment, d.offset))
        .collect();
    let mut object_symbols = bald_script_object_values::object_symbols(
        Some(sc),
        resolution,
        files,
        &bin.placements,
        &bin.merge,
        &bin.script_merge,
    );
    bald_layout_script_state::add_common_symbols(
        Some(sc),
        resolution,
        bin.common_sec,
        &bin.common_offsets,
        &mut object_symbols,
    );
    let mut previous: Option<Symbols> = None;
    let mut snapshot = FxHashMap::default();
    let mut common_block = None;
    for _ in 0..8 {
        bald_layout_script_state::refresh_objsyms(&mut object_symbols, &bin.placements);
        bald_layout_script_state::refresh_common_symbols(&mut object_symbols, common_block);
        let (pass, _) = bald_layout_script_walk::one_pass(
            outsecs,
            &mut bin.placements,
            &PassInputs {
                reserved_loads: 0,
                empty_retention: Default::default(),
                reuse,
                layout: ScriptLayoutInputs {
                    sections: sc,
                    early_defined,
                    order: &order,
                    script_dots: bin.script_aux.dots(),
                    object_symbols: &object_symbols,
                    provided_symbols: provided,
                    base: 0,
                    page,
                    segments: bald_layout_placement::SegmentRules::gnu(false),
                    headerless: false,
                    load_headers: false,
                    always_made: &[],
                },
                plans: &bin.script_plans,
                anchors: &anchors,
                dots: &dots,
                previous_sections: &snapshot,
                previous_relro_len: None,
                previous_symbols: previous.as_ref().map(|p| ScriptSymbols {
                    values: &p.values,
                    sections: &p.sections,
                }),
                headers_size: bald_layout_placement::ehdr_size(arch),
                assign_addresses: true,
                relocatable: true,
                lld: sc.lld,
                injected_tails: &[],
                linker_made: &linker_made,
            },
            arch,
        )?;
        let common_settled = common_block == pass.replayed.bases.commons;
        common_block = pass.replayed.bases.commons;
        let next: FxHashMap<Vec<u8>, SectionSnapshot> = outsecs
            .iter()
            .filter(|o| o.script_name_primary)
            .map(|o| {
                (
                    o.name.to_vec(),
                    SectionSnapshot::new(o.addr, o.lma.get(), o.size),
                )
            })
            .collect();
        let settled = common_settled
            && next == snapshot
            && previous
                .as_ref()
                .is_some_and(|p| p.values == pass.symbols && p.sections == pass.symbol_sections);
        snapshot = next;
        if settled {
            if sc.noinhibit_exec {
                for message in &pass.assertion_failures {
                    sc.lazy_warnings.push_once(format!(
                        "linker script assertion failed: {}",
                        String::from_utf8_lossy(message)
                    ));
                }
            }
            if !sc.noinhibit_exec
                && let Some(message) = pass.assertion_failures.first()
            {
                return Err(bald_error::message_bytes(
                    bald_error::ErrorKind::InvalidInvocation,
                    "linker script assertion failed: ",
                    message,
                )
                .into_anyhow());
            }
            let warnings = bald_layout_script_phdr::validate_relocatable_flags(
                sc,
                outsecs,
                ScriptSymbols {
                    values: &pass.symbols,
                    sections: &pass.symbol_sections,
                },
                &object_symbols,
                page,
                arch,
            )?;
            bin.script_data = pass.replayed.data;
            bin.script_fills = pass.replayed.fills;
            bin.script_aux.set_dots(pass.replayed.dots);
            if let Some((section, base)) = common_block
                && bin.common_sec == Some(section)
            {
                for (_, offset) in &mut bin.common_offsets {
                    *offset += base;
                }
            }
            let values = pass.symbols;
            if order.len() != outsecs.len()
                || order
                    .iter()
                    .enumerate()
                    .any(|(index, section)| section.index() != index)
            {
                bin.script_aux.set_order(order);
            } else {
                bin.script_aux.set_order(Vec::new());
            }
            return Ok(Symbols {
                type_choices: pass.replayed.type_choices,
                memory_cursor: pass.replayed.empty.memory_cursor.unwrap_or(0),
                warnings,
                values,
                sections: pass.symbol_sections,
                note_offsets: pass.replayed.bases.linker_contents,
            });
        }
        previous = Some(Symbols {
            type_choices: None,
            memory_cursor: pass.replayed.empty.memory_cursor.unwrap_or(0),
            warnings: Vec::new(),
            values: pass.symbols,
            sections: pass.symbol_sections,
            note_offsets: Vec::new(),
        });
    }
    Err(bald_error::invalid_invocation(
        "the script's layout does not settle: an expression and the addresses \
         it produces keep changing each other",
    ))
}

/// An AND merge can remove a note that looked available during core binning.
fn hide_absent_property_plans(
    sc: &Sections,
    plans: &mut [bald_layout_script_types::ScriptSecPlan],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) -> FxHashSet<OutputSectionId> {
    let absent: Vec<_> = plans
        .iter()
        .enumerate()
        .filter(|(_, plan)| {
            outsecs[plan.out_sec].size == 0
                && !plan.items.is_empty()
                && plan.items.iter().all(|item| {
                    matches!(
                        item,
                        bald_layout_script_types::ScriptItem::Synthetic {
                            name: b".note.gnu.property"
                        }
                    )
                })
        })
        .map(|(index, _)| index)
        .collect();
    if absent.is_empty() {
        return FxHashSet::default();
    }
    let addressed: FxHashSet<_> = bald_layout_script_flags::addressed_outputs(sc)
        .into_iter()
        .collect();
    let mut hidden = FxHashSet::default();
    for index in absent {
        let plan = &mut plans[index];
        let output = &mut outsecs[plan.out_sec];
        if !addressed.contains(output.name.as_ref()) {
            plan.input_policy |= 4;
            output.align = 0;
            hidden.insert(plan.out_sec);
        }
    }
    hidden
}
