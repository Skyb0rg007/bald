//! Queried default descriptions survive even when GC removes every input.
use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;
use bald_script_expr::Expr;
use bald_script_sections::Sections;

pub fn materialize(outputs: &mut OutSecs, script: Option<&Sections>, arch: Arch, lld: bool) {
    let Some(script) = script.filter(|s| !lld && s.default_precedes) else {
        return;
    };
    let names = script.refs(collect);
    for name in names {
        if outputs.by_name.contains_key(name) {
            continue;
        }
        let write = match name {
            b".text" | b".init" | b".fini" | b".rodata" | b".rodata1" => false,
            b".data" | b".data1" | b".bss" | b".data.rel.ro" | b".tdata" | b".tbss"
            | b".init_array" | b".fini_array" | b".preinit_array" | b".ctors" | b".dtors"
            | b".jcr" => true,
            b".lrodata" | b".ldata" | b".lbss" if arch == Arch::X86_64 => name != b".lrodata",
            _ => continue,
        };
        let flags = SHF_ALLOC
            | if write { SHF_WRITE } else { 0 }
            | bald_gnu_section_policy::name_flags(name, false, arch == Arch::X86_64);
        outputs.get_sec(
            name,
            flags,
            if matches!(name, b".bss" | b".tbss" | b".lbss") {
                SHT_NOBITS
            } else {
                SHT_PROGBITS
            },
        );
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
