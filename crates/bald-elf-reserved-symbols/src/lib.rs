pub mod dynamic;
pub mod headers;
use bald_elf_types::Arch;
use bald_resolve_types::{STANDARD_LINKER_SYMBOLS, is_other_iplt_bound};

#[derive(Clone, Copy)]
pub struct Policy {
    pub arch: Option<Arch>,
    pub lld: bool,
    pub standard: bool,
    pub tls: bool,
}

impl Policy {
    pub fn defines_image(self, name: &[u8], dynamic: bool, shared: bool, pic: bool) -> bool {
        self.defines(name)
            && (name != b"_DYNAMIC" || dynamic)
            && (!shared || name != b"__global_pointer$")
            && !(shared
                && !self.lld
                && (name == b"__tdata_start"
                    || self.arch.is_some_and(Arch::is_riscv)
                        && matches!(name, b"__DATA_BEGIN__" | b"__SDATA_BEGIN__" | b"__BSS_END__")))
            && !(shared
                && !self.lld
                && self.arch == Some(Arch::Ppc32)
                && matches!(name, b"__sbss_start" | b"___sbss_start" | b"__sbss_end" | b"___sbss_end"))
            && (!(shared || pic)
                || !matches!(name, b"__rela_iplt_start" | b"__rela_iplt_end" | b"__rel_iplt_start" | b"__rel_iplt_end"))
            && (!(shared && !self.lld)
                || !matches!(
                    name,
                    b"__executable_start"
                        | b"__dso_handle"
                        | b"__preinit_array_start"
                        | b"__preinit_array_end"
                        | b"__init_array_start"
                        | b"__init_array_end"
                        | b"__fini_array_start"
                        | b"__fini_array_end"
                ))
    }

    pub fn defines(self, name: &[u8]) -> bool {
        if !self.lld && self.standard && gnu_bound(name).is_some() {
            return gnu_target(name, self.arch);
        }
        if !is_linker_defined(name) {
            return false;
        }
        let rela = self.arch.is_none_or(Arch::uses_rela);
        let arm = self.arch.is_some_and(Arch::is_arm);
        if is_other_iplt_bound(name, rela) && !(arm && !self.lld) {
            return false;
        }
        if !self.standard && (STANDARD_LINKER_SYMBOLS.contains(&name) || name == b"__etext") {
            return false;
        }
        match name {
            b"__exidx_start" | b"__exidx_end" => arm,
            b"_SDA_BASE_" => self.arch == Some(Arch::Ppc32),
            b"_SDA2_BASE_" => !self.lld && self.arch == Some(Arch::Ppc32),
            b".TOC." => self.arch.is_some_and(Arch::is_ppc64),
            b"__global_pointer$" => self.arch.is_some_and(Arch::is_riscv),
            b"__init_array_start"
            | b"__init_array_end"
            | b"__fini_array_start"
            | b"__fini_array_end"
            | b"__preinit_array_start"
            | b"__preinit_array_end" => self.lld || self.standard,
            b"__dso_handle" => self.lld,
            b"_TLS_MODULE_BASE_" => self.lld || self.tls,
            b"__etext" => !self.lld,
            _ => true,
        }
    }
}

fn gnu_target(name: &[u8], arch: Option<Arch>) -> bool {
    match name {
        b"__tdata_start" => true,
        b"__data_start" => arch.is_some_and(|a| a.is_arm() || a.is_aarch64() || a.is_sh4()),
        b"__bss_start__" | b"__bss_end__" | b"_bss_end__" | b"__end__" => {
            arch.is_some_and(|a| a.is_arm() || a.is_aarch64())
        }
        b"__DATA_BEGIN__" | b"__SDATA_BEGIN__" | b"__BSS_END__" => arch.is_some_and(Arch::is_riscv),
        b"__sbss_start" | b"___sbss_start" | b"__sbss_end" | b"___sbss_end" => arch == Some(Arch::Ppc32),
        _ => false,
    }
}

/// The default script location of a provided section marker.
pub fn gnu_bound(name: &[u8]) -> Option<(&'static [u8], bool)> {
    Some(match name {
        b"__tdata_start" => (b".tdata", false),
        b"__data_start" | b"__DATA_BEGIN__" => (b".data", false),
        b"__SDATA_BEGIN__" => (b".sdata", false),
        b"__bss_start__" => (b".bss", false),
        b"__bss_end__" | b"_bss_end__" | b"__end__" | b"__BSS_END__" => (b".bss", true),
        b"__sbss_start" | b"___sbss_start" => (b".sbss", false),
        b"__sbss_end" | b"___sbss_end" => (b".sbss", true),
        _ => return None,
    })
}

pub fn is_linker_defined(name: &[u8]) -> bool {
    matches!(
        name,
        b"__ehdr_start"
            | b"__dso_handle"
            | b"__executable_start"
            | b"__bss_start"
            | b"_edata"
            | b"edata"
            | b"etext"
            | b"_etext"
            | b"__etext"
            | b"_end"
            | b"end"
            | b"_GLOBAL_OFFSET_TABLE_"
            // The anchor a local-dynamic sequence names instead of a
            // variable: its address is the module's TLS block, and each
            // variable is reached from it by a DTPOFF addend. GCC's gnu2
            // dialect emits TLSDESC against it, and without a definition
            // every such link failed on an undefined symbol.
            | b"_TLS_MODULE_BASE_"
            | b"__global_pointer$"
            // ppc32's small-data base, which glibc's crt1.o names (r13).
            | b"_SDA_BASE_"
            | b"_SDA2_BASE_"
            // ppc64's TOC pointer: `.got` + 0x8000, what r2 holds.
            | b".TOC."
            | b"_DYNAMIC"
            | b"__rela_iplt_start"
            | b"__rela_iplt_end"
            // The REL spellings: glibc's static startup walks
            // `__rel_iplt_start..end` on i386, where the records are REL.
            | b"__rel_iplt_start"
            | b"__rel_iplt_end"
            | b"__init_array_start"
            | b"__init_array_end"
            | b"__fini_array_start"
            | b"__fini_array_end"
            | b"__preinit_array_start"
            | b"__preinit_array_end"
            // 32-bit ARM's unwind index table, which a static libgcc
            // searches between these.
            | b"__exidx_start"
            | b"__exidx_end"
    )
}

/// GNU's header marker exists only when an input EH frame can make a header.
/// The GNU backend supplies it even when no input references the name.
#[cold]
pub fn eh_frame_hdr(
    mid: &bald_resolve_shards::ResolveMid<'_>,
    files: &[bald_input_types::FileRef<'_>],
    script: Option<&bald_script_sections::Sections>,
    symbols: &mut Vec<(&[u8], bool, bool)>,
    allow_multiple: bool,
) -> anyhow::Result<()> {
    use bald_resolve_types::Definition;
    use bald_script_sections::Place;
    const NAME: &[u8] = b"__GNU_EH_FRAME_HDR";
    let definition = mid.lookup_def(NAME).unwrap_or(&Definition::WeakUndef);
    if symbols.iter().any(|(name, _, _)| *name == NAME)
        || script.and_then(|s| s.claim_linker_made(b".eh_frame_hdr")) == Some(Place::Discard)
        || !files.iter().any(|file| {
            file.sections.iter().enumerate().any(|(index, section)| {
                section.sh_size != 0
                    && file.section_name(section) == b".eh_frame"
                    && file
                        .section_bytes(index)
                        .is_ok_and(|bytes| bytes.len() > 8 || bytes.get(..4).is_some_and(|length| length != [0; 4]))
                    && script.and_then(|s| s.place(file.origin.source(file.name), b".eh_frame", section.sh_flags))
                        != Some(Place::Discard)
            })
        })
    {
        return Ok(());
    }
    if let Definition::Section(origin) = definition {
        let file = files[origin.file.index()];
        if file.symbols[origin.sym.index()].binding() != bald_elf_types::STB_WEAK {
            if !allow_multiple {
                return Err(bald_error::resolution(format!(
                    "multiple definition of __GNU_EH_FRAME_HDR in {}",
                    file.name
                )));
            }
            return Ok(());
        }
    } else if !matches!(definition, Definition::WeakUndef | Definition::DeferredUndef) {
        return Ok(());
    }
    symbols.push((NAME, false, true));
    Ok(())
}

/// GNU synthetic definitions that stay local in the static symbol table.
pub fn local_symbol(name: &[u8]) -> bool {
    matches!(
        name,
        b"__ehdr_start"
            | b"__GNU_EH_FRAME_HDR"
            | b"__exidx_start"
            | b"__exidx_end"
            | b"__rel_iplt_start"
            | b"__rel_iplt_end"
            | b"__rela_iplt_start"
            | b"__rela_iplt_end"
    ) || name.starts_with(b"__preinit_array_")
        || name.starts_with(b"__init_array_")
        || name.starts_with(b"__fini_array_")
}

/// Default-script bounds with ordinary, preemptible ELF visibility.
pub fn gnu_export_bound(name: &[u8]) -> bool {
    matches!(
        name,
        b"__data_start"
            | b"__bss_start__"
            | b"__bss_end__"
            | b"_bss_end__"
            | b"__end__"
            | b"__DATA_BEGIN__"
            | b"__SDATA_BEGIN__"
            | b"__BSS_END__"
    )
}
