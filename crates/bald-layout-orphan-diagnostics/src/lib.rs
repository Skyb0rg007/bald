//! Orphan diagnostics include backend-created sections and late ELF tables.
#![forbid(unsafe_code)]
use bald_args_elf::OrphanHandling;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_REL, SHT_RELA};
use bald_error::implementation::message;
use bald_layout_merge_types::OutputSection;
use bald_script_sections::{Command, Sections};

#[derive(Clone, Copy)]
pub struct Options {
    pub arch: Arch,
    pub lld: bool,
    pub pic: bool,
    pub symbol_tables: bool,
    pub section_headers: bool,
    pub handling: OrphanHandling,
    /// `-r`: no backend inputs or `.comment`; lld adds `.note.GNU-stack`.
    pub relocatable: bool,
}
fn named(sc: &Sections, name: &[u8]) -> bool {
    sc.commands()
        .iter()
        .enumerate()
        .any(|(ci, cmd)| matches!(cmd, Command::Output(os) if os.name.as_bytes() == name) && !sc.dropped(ci))
        || sc.claim_linker_made(name).is_some()
        || matches!(
            name,
            b".rela.got" | b".rel.got" | b".plt.got" | b".comment" | b".symtab" | b".strtab" | b".shstrtab"
        ) && sc
            .place(
                sc.linker_file(),
                name,
                if name == b".plt.got" {
                    SHF_ALLOC | SHF_EXECINSTR
                } else if name.starts_with(b".rel") {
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
    if matches!(opts.handling, OrphanHandling::Place | OrphanHandling::Discard) {
        return Ok(());
    }
    let mut names: Vec<&[u8]> = outsecs
        .iter()
        .enumerate()
        .filter(|(i, o)| {
            // LLD owns emitted static relocations through their target section.
            // Keep allocated dynamic relocations and relocation-named PROGBITS
            // in the ordinary orphan policy.
            if opts.lld && o.flags & SHF_ALLOC == 0 && matches!(o.sh_type, SHT_REL | SHT_RELA) {
                return false;
            }
            fed.get(*i).copied().unwrap_or(false) || o.size != 0 && (opts.lld || o.flags & SHF_ALLOC != 0)
        })
        .map(|(_, o)| o.name.as_ref())
        .collect();
    if opts.lld {
        names.push(if opts.relocatable { b".note.GNU-stack".as_slice() } else { b".comment" });
        if opts.section_headers {
            names.push(b".shstrtab");
            if opts.symbol_tables {
                names.extend([b".symtab".as_slice(), b".strtab"]);
            }
        }
    } else if !opts.relocatable {
        // Empty backend inputs depend on the target and output kind.
        let x86 = matches!(opts.arch, Arch::X86 | Arch::X86_64);
        let ppc64 = opts.arch.is_ppc64();
        let ppc32 = opts.arch == Arch::Ppc32;
        let pic_only = ppc64
            || ppc32
            || matches!(
                opts.arch,
                Arch::Aarch64
                    | Arch::Aarch64Be
                    | Arch::Riscv32
                    | Arch::Riscv64
                    | Arch::Riscv32Be
                    | Arch::Riscv64Be
                    | Arch::S390x
            );
        // ARM creates GOT inputs only on demand; emitted ones are already
        // present in outsecs, unlike x86's unconditional backend inputs.
        if (!pic_only || opts.pic) && !matches!(opts.arch, Arch::Arm | Arch::ArmBe) {
            names.push(b".got");
            // PowerPC lazy slots live in .plt, never in .got.plt.
            if !ppc64 && !ppc32 {
                names.push(b".got.plt");
            }
            names.push(if opts.arch.uses_rela() { b".rela.got" } else { b".rel.got" });
        }
        if x86 && opts.pic {
            names.push(b".plt.got");
        }
        if !pic_only && (!x86 || !opts.pic) {
            names.extend([b".iplt".as_slice(), b".igot.plt"]);
            names.push(if opts.arch.uses_rela() { b".rela.iplt" } else { b".rel.iplt" });
        } else if ppc64 || ppc32 && opts.pic {
            // PPC64 creates these even for static links, PPC32 only for PIC,
            // but no .igot.plt. s390x creates no empty IPLT inputs.
            names.extend([b".iplt".as_slice(), b".rela.iplt"]);
        }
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
            diagnostics.warn(format_args!("orphan section `{name}' is not named by the script"));
        }
    }
    if fatal && !names.is_empty() && !(diagnostics.recovering_errors() && !opts.lld) {
        return Err(bald_error::invalid_invocation(format!(
            "{} orphan section(s) the script does not name (--orphan-handling=error)",
            names.len()
        )));
    }
    Ok(())
}

/// `report` for a `-r` link's script: the sections inputs fed are those
/// some placement names.
pub fn report_relocatable(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    sc: &Sections,
    outsecs: &[OutputSection],
    placements: &[&mut [bald_layout_placement::Placement]],
    (arch, lld, symbol_tables, handling): (Arch, bool, bool, OrphanHandling),
) -> anyhow::Result<()> {
    if matches!(handling, OrphanHandling::Place | OrphanHandling::Discard) {
        return Ok(());
    }
    let opts = Options { arch, lld, pic: false, symbol_tables, section_headers: true, handling, relocatable: true };
    let mut fed: Vec<bool> = outsecs.iter().map(|o| o.inputs.merged()).collect();
    for placement in placements.iter().flat_map(|file| file.iter()) {
        if let Some(slot) = placement.out_sec.output_section().and_then(|s| fed.get_mut(s.index())) {
            *slot = true;
        }
    }
    report(diagnostics, sc, outsecs, &fed, opts)
}

/// GNU's implicit script also owns a fixed vocabulary of input sections.
#[cold]
pub fn default_discard(
    files: &[bald_input_types::FileRef<'_>],
    relocatable: bool,
    discarded: &[Option<Vec<bool>>],
    script: Option<&Sections>,
) -> Vec<Option<Vec<bool>>> {
    files
        .iter()
        .enumerate()
        .map(|(fi, file)| {
            let mut mask = discarded[fi].clone().unwrap_or_else(|| vec![false; file.sections.len()]);
            for (index, section) in file.sections.iter().enumerate().skip(1) {
                if !default_named(file.section_name(section), relocatable, file.e_machine)
                    && script.is_none_or(|script| {
                        script.place(file.name, file.section_name(section), section.sh_flags).is_none()
                    })
                {
                    mask[index] = true;
                }
            }
            Some(mask)
        })
        .collect()
}
#[cold]
pub fn report_default(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[bald_input_types::FileRef<'_>],
    placements: &[&mut [bald_layout_placement::Placement]],
    handling: OrphanHandling,
    relocatable: bool,
) -> anyhow::Result<()> {
    if !matches!(handling, OrphanHandling::Warn | OrphanHandling::Error) {
        return Ok(());
    }
    let mut count = 0;
    for (file, placed) in files.iter().zip(placements) {
        for (index, section) in file.sections.iter().enumerate().skip(1) {
            if placed[index].out_sec == bald_layout_placement::DROPPED
                || default_named(file.section_name(section), relocatable, file.e_machine)
            {
                continue;
            }
            count += 1;
            let name = String::from_utf8_lossy(file.section_name(section));
            if handling == OrphanHandling::Error {
                eprintln!("bald: error: unplaced orphan section `{name}' from `{}`", file.name);
            } else {
                diagnostics.warn(format_args!("orphan section `{name}' from `{}`", file.name));
            }
        }
    }
    if handling == OrphanHandling::Error && count != 0 && !diagnostics.recovering_errors() {
        return Err(message(format!(
            "{count} orphan section(s) the default script does not name (--orphan-handling=error)"
        )));
    }
    Ok(())
}

/// Independent orphan policies packed into one byte for core options.
#[derive(Clone, Copy)]
pub struct CorePolicy(u8);
impl CorePolicy {
    pub fn new(unique: bool, discard: bool) -> Self {
        Self(u8::from(unique) | (u8::from(discard) << 1))
    }
    pub fn unique(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn discard(self) -> bool {
        self.0 & 2 != 0
    }
}

fn default_named(name: &[u8], relocatable: bool, machine: u16) -> bool {
    if relocatable {
        bald_layout_bin_names::named_by_relocatable_script(name, machine)
    } else {
        bald_layout_bin_names::named_by_default_script(name)
            || bald_layout_default_names::emulation_named(name, machine)
    }
}
