//! Preserve GNU default descriptions queried after GC emptied their inputs.
mod policy;
use bald_elf_types::Arch;
use bald_layout_script_types::OutSecs;
use bald_output_section_bits::BackendMetadata;
use bald_script_expr::Expr;
use bald_script_sections::Sections;
use rustc_hash::FxHashSet;
use std::cell::RefCell;

pub fn materialize(
    outputs: &mut OutSecs,
    script: Option<&Sections>,
    arch: Arch,
    shared: bool,
    headerless: bool,
    magic: bald_args_elf::Magic,
) {
    let Some(script) = script.filter(|s| !s.lld && (s.default_precedes || s.insert().is_some())) else {
        return;
    };
    let addressed = RefCell::new(FxHashSet::default());
    let names = script.refs(|expression, names| collect(expression, names, &mut addressed.borrow_mut()));
    let addressed = addressed.into_inner();
    for name in names {
        if outputs.by_name.contains_key(name) {
            continue;
        }
        let Some((flags, kind, alignment)) = policy::description(arch, name, shared, headerless, magic) else {
            continue;
        };
        // ADDR/LOADADDR instantiate the description before expression evaluation,
        // including addresses in an untaken conditional arm.
        let alignment = if addressed.contains(name) {
            alignment.max(policy::addressed_alignment(arch, name, headerless))
        } else {
            alignment
        };
        let id = outputs.get_sec(name, flags, kind);
        outputs.secs[id].align = alignment.max(1);
        outputs.secs[id].backend_metadata = BackendMetadata::default_description(alignment);
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn collect<'a>(expr: &'a Expr, names: &mut Vec<&'a [u8]>, addressed: &mut FxHashSet<&'a [u8]>) {
    match expr {
        Expr::Addr(name) | Expr::LoadAddr(name) => {
            addressed.insert(name.as_bytes());
            names.push(name);
        }
        Expr::SizeOf(name) | Expr::AlignOf(name) => names.push(name),
        Expr::CommandLine(e)
        | Expr::Neg(e)
        | Expr::Not(e)
        | Expr::LogicalNot(e)
        | Expr::Absolute(e)
        | Expr::Log2Ceil(e)
        | Expr::SegmentStart(_, e)
        | Expr::Assert(e, _)
        | Expr::DataSegmentEnd(e) => collect(e, names, addressed),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            collect(a, names, addressed);
            collect(b, names, addressed);
        }
        Expr::Cond(a, b, c) => {
            collect(a, names, addressed);
            collect(b, names, addressed);
            collect(c, names, addressed);
        }
        Expr::Align(a, b) => {
            if let Some(a) = a {
                collect(a, names, addressed);
            }
            collect(b, names, addressed);
        }
        Expr::Chain(a, rest) => {
            collect(a, names, addressed);
            for (_, b) in rest {
                collect(b, names, addressed);
            }
        }
        _ => {}
    }
}

/// The GNU build-attributes description follows the final location counter,
/// unlike debug descriptions explicitly placed at address zero.
pub fn finish_empty(
    outputs: &mut [bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    (arch, page, separate): (Arch, u64, bool),
    magic: bald_args_elf::Magic,
) {
    let Some(index) = outputs.iter().position(|output| {
        output.name.as_ref() == b".gnu.build.attributes" && output.backend_metadata.description_alignment().is_some()
    }) else {
        return;
    };
    let address = if magic == bald_args_elf::Magic::Normal {
        bald_layout_script_defaults::cursor(outputs, order, (arch, page, separate)).tail.value
    } else {
        let end = outputs
            .iter()
            .filter(|output| output.flags & bald_elf_types::SHF_ALLOC != 0)
            .map(|output| output.addr + output.size)
            .max()
            .unwrap_or(0);
        end.next_multiple_of(arch.word_size())
    };
    outputs[index].addr = address;
    outputs[index].lma = bald_address_domains::Lma::at_vma(address);
}

/// GNU omits empty explicitly placed outputs from LOADs, but their input
/// symbols and relocations still use the requested section address.
#[cold]
pub fn place_empty_starts(outputs: &mut [bald_layout_merge_types::OutputSection], starts: &[(String, u64)]) {
    for (name, address) in starts {
        for output in outputs
            .iter_mut()
            .filter(|output| output.size == 0 && !output.inputs.unique() && output.name.as_ref() == name.as_bytes())
        {
            output.addr = *address;
            output.lma = bald_address_domains::Lma::at_vma(*address);
        }
    }
}

#[cfg(test)]
mod tests;
