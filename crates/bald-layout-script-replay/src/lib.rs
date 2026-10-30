pub mod backend;
pub mod validation;
use anyhow::Result;
use bald_layout_placement::Placement;
use bald_layout_script_types::{
    LinkerMade, ReplayOut, ScriptDataSite, ScriptDot, ScriptItem, ScriptSecPlan, ScriptWrite,
};
use bald_script_expr::AssignId;

/// Replay one script output section's body at the address it was given.
/// `. = ALIGN(n)` inside a body aligns an address, so the same body produces
/// different offsets at different addresses — which is why this is a
/// function of the address and not a fact binning could settle alone.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn replay_script_section(
    plan: &ScriptSecPlan,
    sec_addr: u64,
    // Where a `Synthetic` item finds the linker-made section it stands for
    // (see `linker_made`).
    linker_made: &[LinkerMade],
    placements: &mut [&mut [Placement]],
    // `. = <expr>` needs the expression's value, and only layout knows what
    // the symbols in it are worth. Binning's provisional replay passes
    // nothing and leaves the counter where it was; the pass that has real
    // addresses answers, and the layout fixpoint settles the result.
    mut set_dot: Option<&mut dyn FnMut(AssignId, u64) -> Option<u64>>,
) -> Result<ReplayOut> {
    let overflow = || {
        bald_error::invalid_invocation(
            "linker script: cannot move location counter backwards: section body overflows the address space",
        )
    };
    let add = |a: u64, b: u64| a.checked_add(b).ok_or_else(overflow);
    let aligned = |offset: u64, alignment: u64| -> Result<u64> {
        let address = add(sec_addr, offset)?;
        let target = bald_arithmetic::align_up_pow2(address, alignment);
        if target < address {
            return Err(overflow());
        }
        Ok(target - sec_addr)
    };
    let mut out = ReplayOut::default();
    let mut rel = 0u64;
    let mut fill_origin = 0u64;
    let lld = plan.input_policy & 0x80 != 0;
    // LLD applies the last FILL to every hole, including earlier holes.
    let mut fill = lld
        .then(|| {
            plan.items.iter().rev().find_map(|item| match item {
                ScriptItem::Fill { pattern } if !pattern.is_empty() => Some(pattern),
                _ => None,
            })
        })
        .flatten();
    let pad = |from: u64, to: u64, fill: &Option<&Vec<u8>>, origin: u64, out: &mut ReplayOut| {
        if to <= from {
            return;
        }
        if let Some(pattern) = fill {
            let mut pattern = (*pattern).clone();
            if lld && !pattern.is_empty() {
                let phase = ((from - origin) % pattern.len() as u64) as usize;
                pattern.rotate_left(phase);
            }
            out.fills.push(ScriptWrite {
                out_sec: plan.out_sec,
                offset: from,
                len: to - from,
                pattern,
            });
        }
    };
    // A linker-made section described under its own name keeps its own
    // contents at its start (binning lists them there or nowhere), so when
    // another linker-made section comes first in the description — ld's
    // `-z now` scripts write `.got : { *(.got.plt) *(.igot.plt) *(.got) }`
    // — the rest starts after them rather than on top of them.
    let own = linker_made
        .iter()
        .find(|made| made.id == Some(plan.out_sec));
    if let Some(own) = own
        && !(plan.items.iter())
            .any(|item| matches!(*item, ScriptItem::Synthetic { name } if name == own.name))
    {
        rel = own.size;
        fill_origin = rel;
    }
    for item in &plan.items {
        match *item {
            ScriptItem::DynamicRelocs {
                section,
                align,
                advance,
            } => {
                let start = aligned(
                    rel,
                    if advance == 0 {
                        1
                    } else {
                        plan.subalign.unwrap_or(align).max(1)
                    },
                )?;
                pad(rel, start, &fill, fill_origin, &mut out);
                placements[section.file().index()][section.section().index()].offset = start;
                rel = add(start, advance)?;
                fill_origin = rel;
            }
            ScriptItem::Input {
                section,
                align,
                advance,
                zero,
            } => {
                // Against the address, as ld aligns an input section: the
                // two differ only where a script put the section at an
                // address its contents' alignment does not divide.
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = aligned(rel, a)?;
                pad(rel, start, &fill, fill_origin, &mut out);
                rel = start;
                let file = section.file().index();
                let section_index = section.section().index();
                let placement = placements
                    .get_mut(file)
                    .and_then(|file| file.get_mut(section_index))
                    .ok_or_else(|| {
                        bald_error::internal(format!(
                            "internal error: script replay names missing input section {file}:{section_index}"
                        ))
                    })?;
                placement.offset = rel;
                if zero && advance != 0 {
                    out.fills.push(bald_layout_script_types::ScriptWrite {
                        out_sec: plan.out_sec,
                        offset: rel,
                        len: advance,
                        pattern: vec![0],
                    });
                }
                rel = add(rel, advance)?;
                fill_origin = rel;
            }
            // Against the ABSOLUTE address: the script asked for a boundary
            // in the image, not for one relative to wherever the section
            // happened to land.
            // Any multiple, as ld rounds: `. = ALIGN(12)` lands on one of 12.
            ScriptItem::Align(n) => {
                let address = add(sec_addr, rel)?;
                let target = bald_script_operators::align_n(address, n);
                if target < address {
                    return Err(overflow());
                }
                let to = target - sec_addr;
                pad(rel, to, &fill, fill_origin, &mut out);
                rel = to;
            }
            ScriptItem::Advance(n) => {
                let to = add(rel, n)?;
                pad(rel, to, &fill, fill_origin, &mut out);
                rel = to;
            }
            ScriptItem::SetDot { id } => {
                let Some(cb) = set_dot.as_deref_mut() else {
                    continue;
                };
                let Some(target) = cb(id, add(sec_addr, rel)?) else {
                    continue;
                };
                let to = target.saturating_sub(sec_addr);
                if target < sec_addr || to < rel {
                    out.moved_back = Some((id, add(sec_addr, rel)?, target));
                    continue;
                }
                pad(rel, to, &fill, fill_origin, &mut out);
                rel = to;
            }
            ScriptItem::Data { id, size } => {
                out.data
                    .push(ScriptDataSite::new(id, plan.out_sec, rel, size));
                rel = add(rel, size as u64)?;
            }
            ScriptItem::Symbol { id } => {
                out.dots.push(ScriptDot::new(id, plan.out_sec, rel));
                // Tell layout where it lands as we pass it, so a later
                // `. = <expr>` in the same body can read the symbol — the
                // kernel's `.data` sizes the init stack that way.
                if let Some(cb) = set_dot.as_deref_mut() {
                    cb(id, add(sec_addr, rel)?);
                }
            }
            ScriptItem::Fill { ref pattern } => {
                if !lld {
                    fill = Some(pattern);
                }
            }
            ScriptItem::Synthetic { name } => {
                let Some(made) = linker_made.iter().find(|m| m.name == name) else {
                    continue;
                };
                // ld excludes an empty one: no padding for it.
                let align = if made.size == 0 {
                    1
                } else {
                    plan.subalign.unwrap_or(made.align).max(1)
                };
                let start = aligned(rel, align)?;
                out.synthetic_padding += start - rel;
                pad(rel, start, &fill, fill_origin, &mut out);
                if let Some(id) = made.id {
                    out.synthetic.push((id, start));
                }
                rel = add(start, made.size)?;
                fill_origin = rel;
            }
            ScriptItem::Merged { block, align, size } => {
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = aligned(rel, a)?;
                pad(rel, start, &fill, fill_origin, &mut out);
                out.merged.push((block, start));
                rel = add(start, size)?;
                fill_origin = rel;
            }
            ScriptItem::Commons { align, size } => {
                let start = aligned(rel, plan.subalign.unwrap_or(align).max(1))?;
                pad(rel, start, &fill, fill_origin, &mut out);
                out.commons_base = Some(start);
                rel = add(start, size)?;
                fill_origin = rel;
            }
        }
    }
    add(sec_addr, rel)?;
    out.size = rel;
    bald_layout_script_flags::clear_contents(plan, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_layout_merge_types::OutputSectionId;
    use bald_script_expr::DataCommandId;

    fn plan(items: Vec<ScriptItem>) -> ScriptSecPlan {
        ScriptSecPlan {
            address_sensitive: true,
            input_policy: 0,
            memory_eligible: true,
            zero_contents: false,
            out_sec: OutputSectionId::from_u32(0),
            subalign: None,
            items,
            order_groups: Vec::new(),
        }
    }

    #[test]
    fn the_last_representable_address_remains_usable() {
        let body = plan(vec![
            ScriptItem::Align(1),
            ScriptItem::Data {
                id: DataCommandId::from_u32(0),
                size: 1,
            },
        ]);
        let output = replay_script_section(&body, u64::MAX - 1, &[], &mut [], None).unwrap();
        assert_eq!(output.size, 1);
        assert_eq!(output.data[0].offset, 0);
        let aligned = plan(vec![ScriptItem::Align(16)]);
        assert_eq!(
            replay_script_section(&aligned, u64::MAX - 15, &[], &mut [], None)
                .unwrap()
                .size,
            0
        );
    }

    #[test]
    fn storage_blocks_cannot_wrap_the_address_or_the_relative_offset() {
        let blocks = [
            ScriptItem::Commons { align: 1, size: 2 },
            ScriptItem::Merged {
                block: 0,
                align: 1,
                size: 2,
            },
            ScriptItem::Data {
                id: DataCommandId::from_u32(0),
                size: 2,
            },
            ScriptItem::Advance(2),
            ScriptItem::Align(16),
            ScriptItem::Synthetic {
                name: b".note.mock",
            },
        ];
        let made = [LinkerMade {
            sh_type: 0,
            name: b".note.mock",
            id: None,
            size: 2,
            align: 1,
            flags: 0,
        }];
        for block in blocks {
            for (address, prefix) in [(u64::MAX - 1, 0), (0, u64::MAX - 1)] {
                let plan = plan(vec![ScriptItem::Advance(prefix), block.clone()]);
                let error = replay_script_section(&plan, address, &made, &mut [], None)
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("address space"), "{error}");
            }
        }
    }

    #[test]
    fn empty_synthetic_inputs_do_not_force_padding_at_the_address_limit() {
        let mut body = plan(vec![
            ScriptItem::Data {
                id: DataCommandId::from_u32(0),
                size: 1,
            },
            ScriptItem::Synthetic {
                name: b".note.mock",
            },
        ]);
        body.subalign = Some(16);
        let made = [LinkerMade {
            sh_type: 0,
            name: b".note.mock",
            id: None,
            size: 0,
            align: 16,
            flags: 0,
        }];
        let output = replay_script_section(&body, u64::MAX - 1, &made, &mut [], None).unwrap();
        assert_eq!(output.size, 1);
        assert_eq!(output.synthetic_padding, 0);
    }

    #[test]
    fn lld_fill_phase_restarts_after_input_bytes_but_not_data_commands() {
        let mut body = plan(vec![
            ScriptItem::Data {
                id: DataCommandId::from_u32(0),
                size: 1,
            },
            ScriptItem::Synthetic { name: b".mock" },
            ScriptItem::Advance(3),
            ScriptItem::Data {
                id: DataCommandId::from_u32(1),
                size: 2,
            },
            ScriptItem::Advance(7),
            ScriptItem::Fill {
                pattern: vec![0x10, 0x20, 0x30, 0x40],
            },
        ]);
        body.input_policy = 0x80;
        let made = [LinkerMade {
            sh_type: 1,
            name: b".mock",
            id: Some(body.out_sec),
            size: 5,
            align: 1,
            flags: 0,
        }];
        let output = replay_script_section(&body, 0x1000, &made, &mut [], None).unwrap();
        assert_eq!(output.fills.len(), 2);
        assert_eq!(output.fills[0].offset, 6);
        assert_eq!(output.fills[0].pattern, [0x10, 0x20, 0x30, 0x40]);
        assert_eq!(output.fills[1].offset, 11);
        assert_eq!(output.fills[1].pattern, [0x20, 0x30, 0x40, 0x10]);
    }
}
