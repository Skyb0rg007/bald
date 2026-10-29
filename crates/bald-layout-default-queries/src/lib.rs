//! Preserve GNU default descriptions queried after GC emptied their inputs.
mod policy;
use bald_elf_types::Arch;
use bald_layout_script_types::OutSecs;
use bald_output_section_bits::BackendMetadata;
use bald_script_expr::Expr;
use bald_script_sections::Sections;

pub fn materialize(
    outputs: &mut OutSecs,
    script: Option<&Sections>,
    arch: Arch,
    shared: bool,
    headerless: bool,
    magic: bald_args_elf::Magic,
) {
    let Some(script) = script.filter(|s| !s.lld && s.default_precedes) else {
        return;
    };
    for name in script.refs(collect) {
        if outputs.by_name.contains_key(name) {
            continue;
        }
        let Some((flags, kind, alignment)) =
            policy::description(arch, name, shared, headerless, magic)
        else {
            continue;
        };
        let id = outputs.get_sec(name, flags, kind);
        outputs.secs[id].align = alignment.max(1);
        outputs.secs[id].backend_metadata = BackendMetadata::default_description(alignment);
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn collect<'a>(expr: &'a Expr, names: &mut Vec<&'a [u8]>) {
    match expr {
        Expr::Addr(name) | Expr::LoadAddr(name) | Expr::SizeOf(name) | Expr::AlignOf(name) => {
            names.push(name)
        }
        Expr::CommandLine(e)
        | Expr::Neg(e)
        | Expr::Not(e)
        | Expr::LogicalNot(e)
        | Expr::Absolute(e)
        | Expr::Log2Ceil(e)
        | Expr::SegmentStart(_, e)
        | Expr::Assert(e, _)
        | Expr::DataSegmentEnd(e) => collect(e, names),
        Expr::Bin(_, a, b)
        | Expr::Max(a, b)
        | Expr::Min(a, b)
        | Expr::DataSegmentAlign(a, b)
        | Expr::DataSegmentRelroEnd(a, b) => {
            collect(a, names);
            collect(b, names);
        }
        Expr::Cond(a, b, c) => {
            collect(a, names);
            collect(b, names);
            collect(c, names);
        }
        Expr::Align(a, b) => {
            if let Some(a) = a {
                collect(a, names);
            }
            collect(b, names);
        }
        Expr::Chain(a, rest) => {
            collect(a, names);
            for (_, b) in rest {
                collect(b, names);
            }
        }
        _ => {}
    }
}
