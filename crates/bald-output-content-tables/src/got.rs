use anyhow::{Context, Result, bail};
use bald_elf_arch_dynamic::dtv_bias;
use bald_elf_types::Arch;
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::GlobalSet;
use bald_output_apply_types::{RelocationLayout, UnappliedPlaces};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct GotLayout<'view, 'link> {
    arch: Arch,
    ppc64_toc: u64,
    outsecs: &'view [OutputSection],
    got_sec: Option<OutputSectionId>,
    got: &'view GotTable,
    values: &'view [&'link [SymbolValue]],
    tls_base: u64,
    tp_addr: u64,
    shared: bool,
    /// No loader will fill module ids: a static image or static PIE.
    no_loader: bool,
    /// `_DYNAMIC`, or zero in a static image: s390x's and SPARC's GOT[0].
    dynamic_addr: u64,
    /// `--no-apply-dynamic-relocs`: address slots the loader fills stay zero.
    unapplied: Option<UnappliedPlaces<'view>>,
    global_flags: &'view [u8],
    files: &'view [FileRef<'link>],
    pie: bool,
    arm_plt: bool,
}

impl<'view, 'link> GotLayout<'view, 'link> {
    pub fn of(
        relocation: RelocationLayout<'view, 'link>,
        got_sec: Option<OutputSectionId>,
    ) -> Self {
        let dynamic = relocation.dynamic.as_ref();
        Self {
            arch: relocation.arch,
            ppc64_toc: relocation.ppc64_toc,
            outsecs: relocation.outsecs,
            got_sec,
            got: relocation.got,
            values: relocation.values,
            tls_base: relocation.tls_vaddr,
            tp_addr: relocation.tp_addr,
            shared: relocation.shared,
            no_loader: dynamic.is_none_or(|dynamic| !dynamic.loader),
            dynamic_addr: relocation.dynamic_addr,
            unapplied: relocation.unapplied,
            global_flags: relocation.global_flags,
            files: relocation.files,
            pie: relocation.pie,
            arm_plt: relocation.arch.is_arm()
                && dynamic.is_some_and(|dynamic| dynamic.plt_sec.is_some()),
        }
    }

    /// Whether the dynamic writer gives the address slot of `target` a
    /// record — GLOB_DAT for an import, else RELATIVE for a base-relative
    /// target of a PIE or library unless RELR takes it — that the loader
    /// fills without reading the slot.
    fn loader_fills(&self, imports: &GlobalSet, target: GotTarget) -> bool {
        let Some(unapplied) = self.unapplied else {
            return false;
        };
        let relative = self.pie && !unapplied.relr;
        match target {
            GotTarget::Global(global) => {
                imports.contains(&global)
                    || (relative
                        && self.global_flags[global.index()] & bald_reloc_scan::GF_BASE_REL != 0)
            }
            GotTarget::Local(file, symbol) => {
                let symbol = &self.files[file.index()].symbols[symbol.index()];
                relative && !symbol.is_abs() && !symbol.is_undef()
            }
        }
    }
}

pub fn write(output: &mut [u8], resolution: &Resolution, layout: GotLayout<'_, '_>) -> Result<()> {
    if layout.got.auth.is_some() {
        write_selected::<true>(output, resolution, layout)
    } else {
        write_selected::<false>(output, resolution, layout)
    }
}

fn write_selected<const AUTH: bool>(
    output: &mut [u8],
    resolution: &Resolution,
    layout: GotLayout<'_, '_>,
) -> Result<()> {
    let Some(got_section) = layout.got_sec else {
        return Ok(());
    };
    let output_section = layout
        .outsecs
        .get(got_section.index())
        .context("GOT output-section index is out of range")?;
    if output_section.is_nobits() {
        return Ok(());
    }
    let tls_base = layout.tls_base;
    let target_value = |target: GotTarget| -> Result<u64> {
        Ok(match target {
            GotTarget::Global(index) => {
                let global = &resolution.globals[index.index()];
                // A deferred-undefined slot target (`call *___tls_get_addr@GOT`
                // kept with no definition) has no address to store.
                global.value().with_context(|| {
                    format!(
                        "undefined symbol {} (reference survived TLS relaxation)",
                        String::from_utf8_lossy(global.name)
                    )
                })?
            }
            GotTarget::Local(file, section) => {
                layout.values[file.index()][section.index()].resolved_value()
            }
        })
    };
    let loader_bound = |target: GotTarget| -> bool {
        matches!(target, GotTarget::Global(index)
            if layout.global_flags[index.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0)
    };
    let weak_undefined = |target: GotTarget| -> bool {
        matches!(target, GotTarget::Global(index)
            if matches!(resolution.globals[index.index()].def, Definition::WeakUndef))
    };
    let dtp_value = |target| -> Result<u64> {
        Ok(if weak_undefined(target) {
            0
        } else {
            target_value(target)?.wrapping_sub(tls_base)
        }
        .wrapping_sub(dtv_bias(layout.arch)))
    };
    let word = usize::try_from(layout.arch.word_size()).context("ELF word size exceeds usize")?;
    let section_start =
        usize::try_from(output_section.offset).context("GOT output offset exceeds usize")?;
    let section_size =
        usize::try_from(output_section.size).context("GOT output size exceeds usize")?;
    let section_end = section_start
        .checked_add(section_size)
        .context("GOT output range overflows usize")?;
    if section_end > output.len() {
        bail!("GOT output range exceeds the image");
    }
    for &(entry, got_offset) in &layout.got.entries {
        let write_size = match entry {
            GotEntry::TlsDesc(_) => continue,
            GotEntry::TlsIndex(_) | GotEntry::TlsLdIndex | GotEntry::AuthTlsDesc(_) => word
                .checked_mul(2)
                .context("GOT TLS-index width overflows usize")?,
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..)
            | GotEntry::AuthAddr(_) => word,
        };
        let offset = usize::try_from(got_offset).context("GOT entry offset exceeds usize")?;
        let end = offset
            .checked_add(write_size)
            .context("GOT entry range overflows usize")?;
        if end > section_size {
            bail!("GOT entry range exceeds its output section");
        }
    }
    // Straight in the target's order: on a REL target the dynamic writer
    // puts addends in these slots concurrently, in that order too.
    let big = layout.arch.big_endian();
    let put = |output: &mut [u8], offset: usize, value: u64| {
        bald_elf_byteorder::write(output, offset, word, big, value);
    };
    // The s390x psABI reserves GOT[0..3] and has GOT[0] hold the link-time
    // address of `_DYNAMIC` (see `GotTable::new`). GNU ld does the same on
    // SPARC, where glibc's static PIE start-up reads it, and ppc32 reserves
    // GOT[0] for it for the same reason.
    if matches!(
        layout.arch,
        Arch::Aarch64
            | Arch::Aarch64Be
            | Arch::S390x
            | Arch::Sparc64
            | Arch::Ppc32
            | Arch::Riscv64
            | Arch::Riscv64Be
            | Arch::Riscv32
            | Arch::Riscv32Be
    ) && section_size >= word
        || (layout.arch.is_arm() || layout.arch.is_loongarch())
            && !layout.arm_plt
            && layout
                .got
                .entries
                .first()
                .map_or(layout.got.size, |entry| entry.1)
                >= layout.got.word
            && section_size >= word
    {
        put(output, section_start, layout.dynamic_addr);
    }
    // The psABI's reserved `.got[0]`: the TOC pointer, a link-time value.
    if layout.arch.is_ppc64() && section_size >= word {
        put(output, section_start, layout.ppc64_toc);
    }
    let imports = layout
        .unapplied
        .map(|unapplied| GlobalSet::from_slice(unapplied.glob_dat, resolution.globals.len()));
    for &(entry, got_offset) in &layout.got.entries {
        // The preflight above proved every write fits the section.
        let output_offset = || section_start + got_offset as usize;
        match entry {
            GotEntry::AuthAddr(target) => {
                debug_assert!(AUTH);
                if let Some(value) = layout.got.auth.as_ref().and_then(|auth| {
                    auth.unsigned
                        .get(&bald_got_types::auth::AuthSite::Address(target))
                }) {
                    put(output, output_offset(), *value);
                    continue;
                }
                let typ = match target {
                    GotTarget::Local(file, symbol) => {
                        layout.files[file.index()].symbols[symbol.index()].sym_type()
                    }
                    GotTarget::Global(global) => match resolution.globals[global.index()].def {
                        Definition::Section(site) => {
                            layout.files[site.file.index()].symbols[site.sym.index()].sym_type()
                        }
                        Definition::Dynamic { sym_type, .. }
                        | Definition::Absolute { sym_type, .. } => sym_type,
                        Definition::LinkerDefined => resolution
                            .script_symbol(global)
                            .map_or(resolution.globals[global.index()].undef_type, |symbol| {
                                symbol.sym_type
                            }),
                        Definition::Common { .. }
                        | Definition::WeakUndef
                        | Definition::DeferredUndef
                        | Definition::DiscardedCommon { .. } => {
                            resolution.globals[global.index()].undef_type
                        }
                    },
                };
                let function = matches!(
                    typ,
                    bald_elf_types::STT_FUNC | bald_elf_types::STT_GNU_IFUNC
                );
                let packed = layout
                    .got
                    .auth
                    .as_ref()
                    .and_then(|auth| auth.packing.as_ref())
                    .and_then(|plan| {
                        plan.addends
                            .get(&bald_got_types::auth::AuthSite::Address(target))
                    })
                    .copied()
                    .unwrap_or(0) as u32;
                put(
                    output,
                    output_offset(),
                    (1u64 << 63) | if function { 0 } else { 2u64 << 60 } | u64::from(packed),
                );
                continue;
            }
            GotEntry::Addr(_) | GotEntry::AddrAt(..) => {
                let (target, addend) = layout
                    .got
                    .address_entry(entry)
                    .context("missing addended GOT target")?;
                if !imports
                    .as_ref()
                    .is_some_and(|imports| layout.loader_fills(imports, target))
                {
                    put(
                        output,
                        output_offset(),
                        target_value(target)?.wrapping_add(addend as u64),
                    );
                }
            }
            GotEntry::DtpOff(_) | GotEntry::DtpOffAt(..) => {
                let (target, addend) = layout
                    .got
                    .dtpoff_entry(entry)
                    .context("missing GOT DTP-relative target")?;
                if !loader_bound(target) {
                    let value = dtp_value(target)?.wrapping_add_signed(addend);
                    put(output, output_offset(), value);
                }
            }
            GotEntry::TpOff(_) | GotEntry::TpOffAt(..) => {
                let (target, addend) = layout
                    .got
                    .tpoff_entry(entry)
                    .context("missing GOT TP-relative target")?;
                if !(layout.shared || loader_bound(target)) {
                    // A weak thread-local with no definition has TP offset
                    // zero, including when an unrelaxed access uses a slot.
                    let value = if weak_undefined(target) {
                        0
                    } else {
                        target_value(target)?.wrapping_sub(layout.tp_addr)
                    };
                    put(output, output_offset(), value.wrapping_add_signed(addend));
                }
            }
            GotEntry::NegTpOff(target) => {
                if !(layout.shared || loader_bound(target)) {
                    put(
                        output,
                        output_offset(),
                        if weak_undefined(target) {
                            0
                        } else {
                            layout.tp_addr.wrapping_sub(target_value(target)?)
                        },
                    );
                }
            }
            GotEntry::TlsIndex(target) => {
                if !loader_bound(target) {
                    let value = dtp_value(target)?;
                    put(output, output_offset() + word, value);
                }
                // A static image has no loader to fill the module id: the
                // executable is module 1, including targets that keep GD.
                if layout.no_loader {
                    put(output, output_offset(), 1);
                }
            }
            GotEntry::TlsLdIndex => {
                if layout.no_loader {
                    put(output, output_offset(), 1);
                }
            }
            GotEntry::TlsDesc(_) => {}
            GotEntry::AuthTlsDesc(_) => {
                debug_assert!(AUTH);
                let at = output_offset();
                if at.checked_add(16).is_none_or(|end| end > section_end) {
                    bail!("authenticated TLSDESC exceeds GOT section");
                }
                put(output, at, 1u64 << 63);
                put(output, at + 8, (1u64 << 63) | (2u64 << 60));
            }
        }
    }
    Ok(())
}
