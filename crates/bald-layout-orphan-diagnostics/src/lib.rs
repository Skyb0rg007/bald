//! Orphan diagnostics include backend-created sections and late ELF tables.
#![forbid(unsafe_code)]
use bald_args_elf::OrphanHandling;
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_layout_merge_types::OutputSection;
use bald_script_sections::{Command, Sections};

#[derive(Clone, Copy)]
pub struct Options {
    pub arch: Arch,
    pub lld: bool,
    pub symbol_tables: bool,
    pub section_headers: bool,
    pub handling: OrphanHandling,
}
fn named(sc: &Sections, name: &[u8]) -> bool {
    sc.commands().iter().enumerate().any(|(ci, cmd)| {
        matches!(cmd, Command::Output(os) if os.name.as_bytes() == name) && !sc.dropped(ci)
    }) || sc.claim_linker_made(name).is_some()
        || matches!(
            name,
            b".rela.got" | b".rel.got" | b".comment" | b".symtab" | b".strtab" | b".shstrtab"
        ) && sc
            .place(
                sc.linker_file(),
                name,
                if name.starts_with(b".rel") {
                    SHF_ALLOC
                } else {
                    0
                },
            )
            .is_some()
}
pub fn report(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    opts: Options,
) -> anyhow::Result<()> {
    if matches!(
        opts.handling,
        OrphanHandling::Place | OrphanHandling::Discard
    ) {
        return Ok(());
    }
    let mut names: Vec<&[u8]> = outsecs
        .iter()
        .enumerate()
        .filter(|(i, o)| {
            fed.get(*i).copied().unwrap_or(false)
                || o.size != 0 && (opts.lld || o.flags & SHF_ALLOC != 0)
        })
        .map(|(_, o)| o.name.as_ref())
        .collect();
    if opts.lld {
        names.push(b".comment");
        if opts.section_headers {
            names.push(b".shstrtab");
            if opts.symbol_tables {
                names.extend([b".symtab".as_slice(), b".strtab"]);
            }
        }
    } else {
        // GNU creates these backend input sections even when they remain empty.
        names.extend([b".got".as_slice(), b".got.plt", b".iplt", b".igot.plt"]);
        names.extend(if opts.arch.uses_rela() {
            [b".rela.got".as_slice(), b".rela.iplt"]
        } else {
            [b".rel.got".as_slice(), b".rel.iplt"]
        });
    }
    names.sort_unstable();
    names.dedup();
    names.retain(|name| !named(sc, name));
    let fatal = opts.handling == OrphanHandling::Error;
    for name in &names {
        let name = String::from_utf8_lossy(name);
        if fatal {
            eprintln!("bald: error: orphan section `{name}' is not named by the script");
        } else {
            diagnostics.warn(format_args!(
                "orphan section `{name}' is not named by the script"
            ));
        }
    }
    if fatal && !names.is_empty() {
        return Err(bald_error::invalid_invocation(format!(
            "{} orphan section(s) the script does not name (--orphan-handling=error)",
            names.len()
        )));
    }
    Ok(())
}
