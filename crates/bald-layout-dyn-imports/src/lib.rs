//! How an executable or shared library binds each symbol it imports: a
//! PLT entry, a GOT slot, a copy relocation or a symbolic word.

pub mod protected;

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_elf_types::{Arch, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS};
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_layout_dyn_select::{EffectiveDynamic, RefFlags};
use bald_layout_types::{CopyRelocation, GlobalSet, PltSlotId};
use bald_resolve_types::{Definition, Resolution};

use bald_layout_dyn_strings::base::dynamic_metadata;

struct ImportCandidate<'a> {
    name: &'a [u8],
    symbol_type: u8,
    size: u64,
    flags: RefFlags,
    /// A shared library defines it (not a preemptible export of ours).
    is_import: bool,
}

#[derive(Clone, Copy)]
pub struct ImportPolicy<'a> {
    pub retained_dsos: &'a [DsoId],
    pub ignore_data_address_equality: bool,
    pub ignore_function_address_equality: bool,
    pub arch: Arch,
    pub shared: bool,
    pub pie: bool,
    pub lld: bool,
    pub noinhibit_exec: bool,
    pub diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
}

pub struct ClassifiedImports {
    pub recovered_direct: Vec<GlobalId>,
    pub plt_syms: Vec<GlobalId>,
    pub plt_map: FxHashMap<GlobalId, PltSlotId>,
    pub canonical_plts: GlobalSet,
    pub glob_dat: Vec<GlobalId>,
    pub copies: Vec<CopyRelocation>,
    pub abs_imports: Vec<GlobalId>,
}

/// How one import is classified; decided per import in parallel, then
/// assembled in import order.
enum Outcome {
    Skip,
    Got,
    Import { got: bool, slot: Slot },
    Untyped { got: bool, slot: Slot },
}

enum Slot {
    RecoveredDirect { plt_call: bool },
    None,
    Plt { canonical: bool },
    Copy,
    AbsImport,
}

#[expect(clippy::wildcard_enum_match_arm)]
pub fn classify(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    policy: ImportPolicy<'_>,
    import_flags: &bald_layout_dyn_select::ImportFlags,
    import_order: &[GlobalId],
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
) -> Result<ClassifiedImports> {
    let weak_aliases = bald_dso_aliases::StrongAliases::default();
    // The target and output policy is constant across all imports.
    let canonical_ifunc_word = !policy.shared
        && !policy.pie
        && (!policy.lld && (policy.arch.is_riscv() || policy.arch.is_arm()) || policy.arch == Arch::Sparc64);
    let canonical_function_word = !policy.shared
        && !policy.pie
        && !policy.lld
        && (policy.arch.is_aarch64()
            || policy.arch.is_arm()
            || policy.arch.is_riscv()
            || matches!(policy.arch, Arch::S390x | Arch::Sparc64 | Arch::M68k)
            || policy.arch.is_sh4());
    // Large shared links import over a million symbols; each needs two hash
    // lookups, so classify them in parallel and keep only the assembly serial.
    let outcomes: Vec<Result<Outcome>> = import_order
        .par_iter()
        .map(|&global_index| {
            let mut flags = import_flags[&global_index];
            if flags.0 & RefFlags::NOTEXT_DIRECT != 0
                && (!policy.lld && protected::gnu(policy.arch).copy_with_warning
                    || protected_dso(dsos, resolution, effective, global_index, policy, &weak_aliases).is_none())
            {
                // `ImportKind::NotextDirect`: a copy or canonical PLT entry
                // but for a protected symbol, whose word stays symbolic.
                flags.set(RefFlags::DIRECT);
            }
            if canonical_ifunc_word
                && flags.0 & (RefFlags::ABS_REF | RefFlags::DIRECT) == RefFlags::ABS_REF
                && dso_ifunc(dsos, resolution, effective, global_index)
            {
                // GNU ld's RISC-V and SPARC executables point a writable word at a
                // library's IFUNC through a canonical PLT entry: glibc's
                // loader would call the resolver plus the word's addend.
                flags.set(RefFlags::DIRECT);
            }
            let global = &resolution.globals[global_index.index()];
            // A weak reference that no retained library answers (the
            // --as-needed one defining it was left out) is unbound. A
            // version requirement needs a library to record it against, so
            // an unbound `name@VER` is an error even when weak, as in lld
            // and GNU ld; otherwise an executable treats it as if nothing
            // defined it.
            let unbound_weak = matches!(global.def, Definition::Dynamic { weak: true, .. })
                && effective.get(&global_index).is_some_and(|metadata| metadata.source.dso().is_none());
            if (unbound_weak || matches!(global.def, Definition::WeakUndef)) && global.name.contains(&b'@') {
                bail!("undefined symbol: {} (no needed library provides it)", String::from_utf8_lossy(global.name));
            }
            if !policy.lld
                && !policy.shared
                && matches!(global.def, Definition::WeakUndef)
                && global.strong_ref.is_some()
            {
                return Ok(Outcome::Import {
                    got: flags.got(),
                    slot: if flags.plt_call() { Slot::Plt { canonical: false } } else { Slot::None },
                });
            }
            if matches!(global.def, Definition::WeakUndef)
                && (global.strong_ref.is_none() || policy.lld || !matches!(policy.arch, Arch::X86 | Arch::X86_64))
                || (unbound_weak && !policy.shared)
            {
                // An executable calling a weak name the loader may still
                // bind gets a PLT entry for the call, as with ld and lld. It
                // is not canonical: the symbol's link-time value stays 0, so
                // `if (&hook)` still reads the loader's answer.
                if policy.pie && policy.arch == Arch::X86 && flags.direct() && flags.abs_ref() && !flags.plt_call() {
                    return Ok(Outcome::Import { got: flags.got(), slot: Slot::AbsImport });
                }
                if !policy.shared && (flags.direct() || flags.plt_call()) {
                    return Ok(Outcome::Import { got: flags.got(), slot: Slot::Plt { canonical: false } });
                }
                return Ok(if flags.got() { Outcome::Got } else { Outcome::Skip });
            }
            let mut untyped = false;
            let (symbol_type, size, is_import) = match dynamic_metadata(global_index, resolution, effective) {
                Some(metadata) => {
                    // GNU warns only for a provided untyped definition with no PLT call.
                    untyped = !policy.lld
                        && metadata.source.dso().is_some()
                        && !flags.plt_call()
                        && metadata.sym_type == STT_NOTYPE
                        && metadata.size == 0;
                    (metadata.sym_type, metadata.size, true)
                }
                None => match global.def {
                    Definition::Section(reference) => {
                        let symbol = &files[reference.file.index()].symbols[reference.sym.index()];
                        (symbol.sym_type(), symbol.st_size, false)
                    }
                    Definition::Common { size, .. } => (STT_OBJECT, size, false),
                    // A script or --defsym symbol a shared library
                    // exports is as interposable as an object's: its GOT slot is the
                    // loader's to fill.
                    Definition::LinkerDefined | Definition::Absolute { .. } => (STT_NOTYPE, 0, false),
                    Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => return Ok(Outcome::Skip),
                },
            };
            let aarch64_data_function = !policy.lld
                && !policy.shared
                && !policy.pie
                && policy.arch.is_aarch64()
                && is_import
                && symbol_type == STT_FUNC
                && flags.abs_ref()
                && !flags.direct()
                && flags.0 & RefFlags::TEXT_WORD == 0;
            if canonical_function_word && is_import && symbol_type == STT_FUNC && flags.abs_ref() {
                flags.set(RefFlags::DIRECT);
            }
            if policy.shared
                && !policy.lld
                && !is_import
                && global.visibility() == 3
                && (symbol_type == STT_OBJECT
                    || symbol_type == STT_FUNC && matches!(policy.arch, Arch::X86 | Arch::X86_64))
            {
                flags.0 &= !RefFlags::GOT;
            }
            if flags.tls() {
                return Ok(Outcome::Skip);
            }
            if policy.shared && !policy.lld && !is_import && global.visibility() == 3 && symbol_type == STT_FUNC {
                flags.0 &= !RefFlags::PLT_CALL;
            }
            if flags.0 & RefFlags::TEXT_WORD != 0
                && !(!policy.lld && protected::gnu(policy.arch).copy_with_warning)
                && is_import
                && !(policy.lld && policy.ignore_data_address_equality && symbol_type == STT_OBJECT)
            {
                refuse_protected_text_word(dsos, resolution, effective, global_index, policy, &weak_aliases)?;
            }
            let slot = if policy.shared {
                classify_shared(global.name, symbol_type, is_import, flags)?
            } else if policy.pie && policy.arch.is_sh4() && !flags.direct() {
                // An SH-4 PIE's PLT reaches its slots through r12, which only
                // PIC callers set up, so no address may lead into it: an
                // address is a symbolic dynamic relocation instead (mold's
                // DYNREL), and a call gets an ordinary PLT entry.
                if flags.plt_call() {
                    Slot::Plt { canonical: false }
                } else if (flags.abs_ref() || flags.size()) && is_import {
                    Slot::AbsImport
                } else {
                    Slot::None
                }
            } else if flags.direct() || flags.plt_call() || flags.abs_ref() {
                let slot = classify_executable(
                    ImportCandidate { name: global.name, symbol_type, size, flags, is_import },
                    policy,
                )?;
                match slot {
                    // An i386 PIE's PLT entries require %ebx. The scanner
                    // leaves PC32 imports to the loader; remaining direct
                    // demands (PC16/PC8/GOTOFF) cannot use that path or PLT.
                    Slot::Plt { .. } if policy.pie && policy.arch == Arch::X86 && flags.direct() => {
                        bail!(
                            "symbol '{}' cannot be preempted; recompile with -fPIE",
                            String::from_utf8_lossy(global.name)
                        )
                    }
                    Slot::Copy
                        if policy.lld
                            && policy.noinhibit_exec
                            && !policy.ignore_data_address_equality
                            && protected_dso(dsos, resolution, effective, global_index, policy, &weak_aliases)
                                .is_some() =>
                    {
                        recover_direct(
                            policy,
                            flags,
                            format!("cannot preempt protected data symbol `{}`", String::from_utf8_lossy(global.name)),
                        )?
                    }
                    Slot::Plt { canonical: true } => canonical_unless_protected(
                        dsos,
                        resolution,
                        effective,
                        (
                            global_index,
                            if aarch64_data_function { RefFlags(flags.0 & !RefFlags::DIRECT) } else { flags },
                        ),
                        policy,
                        &weak_aliases,
                    )?,
                    slot => slot,
                }
            } else if flags.size() && is_import {
                // Only a SIZE relocation names it: the loader reads the
                // definition's size, wherever that lives.
                Slot::AbsImport
            } else {
                Slot::None
            };
            Ok(if untyped {
                Outcome::Untyped { got: flags.got(), slot }
            } else {
                Outcome::Import { got: flags.got(), slot }
            })
        })
        .collect();
    let mut imports = ClassifiedImports {
        recovered_direct: Vec::new(),
        plt_syms: Vec::new(),
        plt_map: FxHashMap::default(),
        canonical_plts: GlobalSet::default(),
        glob_dat: Vec::new(),
        copies: Vec::new(),
        abs_imports: Vec::new(),
    };
    let mut canonical = Vec::new();
    let plt_count = outcomes
        .iter()
        .filter(|outcome| {
            matches!(
                outcome,
                Ok(Outcome::Import { slot: Slot::Plt { .. } | Slot::RecoveredDirect { plt_call: true }, .. }
                    | Outcome::Untyped { slot: Slot::Plt { .. } | Slot::RecoveredDirect { plt_call: true }, .. })
            )
        })
        .count();
    imports.plt_map.reserve(plt_count);
    imports.plt_syms.reserve(plt_count);
    for (&global_index, outcome) in import_order.iter().zip(outcomes) {
        let outcome = outcome?;
        if matches!(outcome, Outcome::Untyped { .. })
            && let Some(diagnostics) = policy.diagnostics
        {
            diagnostics.warn(format_args!(
                "type and size of dynamic symbol `{}' are not defined",
                String::from_utf8_lossy(resolution.globals[global_index.index()].name)
            ));
        }
        let (got, slot) = match outcome {
            Outcome::Skip => continue,
            Outcome::Got => (true, Slot::None),
            Outcome::Import { got, slot } | Outcome::Untyped { got, slot } => (got, slot),
        };
        if got {
            imports.glob_dat.push(global_index);
        }
        let slot = if let Slot::RecoveredDirect { plt_call } = slot {
            imports.recovered_direct.push(global_index);
            imports.abs_imports.push(global_index);
            if plt_call { Slot::Plt { canonical: false } } else { Slot::None }
        } else {
            slot
        };
        match slot {
            Slot::RecoveredDirect { .. } => unreachable!("recovery normalized above"),
            Slot::None => {}
            Slot::Plt { canonical: address } => {
                let Some(index) = PltSlotId::try_from_usize(imports.plt_syms.len()) else {
                    return Err(bald_error::unsupported("too many PLT slots"));
                };
                imports.plt_map.insert(global_index, index);
                imports.plt_syms.push(global_index);
                if address {
                    canonical.push(global_index);
                }
            }
            Slot::Copy => {
                if !policy.lld
                    && protected::gnu(policy.arch).copy_with_warning
                    && let Some(diagnostics) = policy.diagnostics
                    && let Some((_, name)) =
                        protected_symbol(dsos, resolution, effective, global_index, policy, &weak_aliases)
                {
                    diagnostics.warn(format_args!(
                        "copy reloc against protected `{}` is dangerous",
                        String::from_utf8_lossy(name)
                    ));
                }
                imports.copies.push(CopyRelocation {
                    global: global_index,
                    duplicate: false,
                    readonly: false,
                    weak: false,
                    address: 0,
                });
            }
            Slot::AbsImport => imports.abs_imports.push(global_index),
        }
    }
    imports.canonical_plts = GlobalSet::from_indices(canonical, resolution.globals.len());
    Ok(imports)
}

/// GNU ld refuses an executable's read-only absolute word naming a library's
/// protected symbol (`ImportKind::TextWord`) as it would the copy such a word
/// asks for without `-z notext`, also where the word is a text relocation:
/// under `-z nocopyreloc`, and in a PIE on AArch64. lld links it.
#[cold]
fn refuse_protected_text_word<'link>(
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    global_index: GlobalId,
    policy: ImportPolicy<'_>,
    weak_aliases: &bald_dso_aliases::StrongAliases<'link>,
) -> Result<()> {
    if let Some((dso, name)) = protected_symbol(dsos, resolution, effective, global_index, policy, weak_aliases) {
        bail!(
            "copy relocation against non-copyable protected symbol `{}' in {}",
            String::from_utf8_lossy(name),
            dso.name
        );
    }
    Ok(())
}

/// The shared library defining `global_index`, and its definition there.
#[cold]
fn dso_def<'d, 'link>(
    dsos: &'d [bald_dynamic::SharedObject<'link>],
    resolution: &Resolution,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    global_index: GlobalId,
) -> Option<(&'d bald_dynamic::SharedObject<'link>, &'link bald_dynamic::DsoSym<'link>)> {
    let name = resolution.globals[global_index.index()].name;
    let source = dynamic_metadata(global_index, resolution, effective)?.source;
    let dso = &dsos[source.dso()?.index()];
    Some((dso, *dso.definition(name)?))
}

/// The shared library defining `global_index` if it defines it protected.
#[cold]
fn protected_dso<'d, 'link>(
    dsos: &'d [bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    global_index: GlobalId,
    policy: ImportPolicy<'_>,
    weak_aliases: &bald_dso_aliases::StrongAliases<'link>,
) -> Option<&'d bald_dynamic::SharedObject<'link>> {
    protected_symbol(dsos, resolution, effective, global_index, policy, weak_aliases).map(|(dso, _)| dso)
}

#[cold]
fn protected_symbol<'d, 'link>(
    dsos: &'d [bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    global_index: GlobalId,
    policy: ImportPolicy<'_>,
    weak_aliases: &bald_dso_aliases::StrongAliases<'link>,
) -> Option<(&'d bald_dynamic::SharedObject<'link>, &'link [u8])> {
    let global = &resolution.globals[global_index.index()];
    let provider = dynamic_metadata(global_index, resolution, effective)?.source.dso()?;
    let dso = &dsos[provider.index()];
    let symbol = *dso.definition(global.name)?;
    let (name, symbol) = if symbol.protected {
        (global.name, symbol)
    } else if !policy.lld && !policy.shared && symbol.weak && symbol.sym_type == STT_OBJECT {
        weak_aliases.find(dsos, provider.index(), symbol)?
    } else {
        return None;
    };
    (symbol.protected
        && (policy.lld
            || policy
                .retained_dsos
                .iter()
                .rev()
                .filter_map(|id| dsos[id.index()].defs.get(name))
                .find(|symbol| symbol.version.is_some())
                .is_none_or(|symbol| symbol.protected)))
    .then_some((dso, name))
}

/// Whether a shared library defines `global_index` as an IFUNC it does
/// not bind locally.
#[cold]
fn dso_ifunc(
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &Resolution,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    global_index: GlobalId,
) -> bool {
    dso_def(dsos, resolution, effective, global_index)
        .is_some_and(|(_, symbol)| symbol.sym_type == STT_GNU_IFUNC && !symbol.protected)
}

/// A canonical PLT entry gives a function its process-wide address, which
/// a library binding the function locally (STV_PROTECTED) would not use:
/// an address taken that way is refused, as by lld ("cannot preempt
/// symbol") and GNU ld; a RISC-V call alone takes an ordinary entry. On
/// ARM and RISC-V permit canonical addresses silently. On m68k and SH-4,
/// which lld lacks, non-PIC code calls through an absolute
/// address too, which GNU ld accepts with a warning, and so does this.
fn canonical_unless_protected<'link>(
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    (global_index, flags): (GlobalId, RefFlags),
    policy: ImportPolicy<'_>,
    weak_aliases: &bald_dso_aliases::StrongAliases<'link>,
) -> Result<Slot> {
    let name = resolution.globals[global_index.index()].name;
    let Some(dso) = protected_dso(dsos, resolution, effective, global_index, policy, weak_aliases) else {
        return Ok(Slot::Plt { canonical: true });
    };
    if policy.lld && policy.ignore_function_address_equality {
        return Ok(Slot::Plt { canonical: true });
    }
    if !takes_address(flags, policy.arch) {
        return Ok(Slot::Plt { canonical: false });
    }
    let backend = protected::gnu(policy.arch);
    if !policy.lld
        && (backend.function_address == protected::FunctionAddress::Accept
            || !policy.shared
                && !policy.pie
                && policy.arch.is_aarch64()
                && flags.abs_ref()
                && !flags.direct()
                && flags.0 & RefFlags::TEXT_WORD == 0)
    {
        return Ok(Slot::Plt { canonical: true });
    }
    if backend.function_address == protected::FunctionAddress::Warn {
        if let Some(diagnostics) = policy.diagnostics {
            diagnostics.warn(format_args!(
                "direct reference to protected function `{}' in `{}' may break pointer equality",
                String::from_utf8_lossy(name),
                dso.name
            ));
        }
        return Ok(Slot::Plt { canonical: true });
    }
    recover_direct(
        policy,
        flags,
        format!(
            "cannot preempt symbol `{}': non-PIC code takes the address of a protected function \
         in {} (recompile with -fPIC)",
            String::from_utf8_lossy(name),
            dso.name
        ),
    )
}

fn classify_shared(name: &[u8], symbol_type: u8, is_import: bool, flags: RefFlags) -> Result<Slot> {
    if flags.plt_call() || flags.direct() {
        if symbol_type == STT_OBJECT && flags.direct() {
            bail!(
                "direct reference to interposable data symbol `{}` cannot be used when making a \
                 shared object (recompile with -fPIC, or bind it locally with -Bsymbolic or a \
                 version script)",
                String::from_utf8_lossy(name)
            );
        }
        Ok(Slot::Plt { canonical: false })
    } else if (flags.abs_ref() || flags.size()) && is_import {
        Ok(Slot::AbsImport)
    } else {
        Ok(Slot::None)
    }
}

fn classify_executable(candidate: ImportCandidate<'_>, policy: ImportPolicy<'_>) -> Result<Slot> {
    let arch = policy.arch;
    if candidate.is_import && candidate.symbol_type == STT_TLS && candidate.flags.direct() {
        return recover_direct(
            policy,
            candidate.flags,
            format!(
                "cannot refer directly to shared thread-local symbol `{}' from an executable (recompile with -fPIC)",
                String::from_utf8_lossy(candidate.name)
            ),
        );
    }
    // ppc64 code reaches data through `.toc` pointers, and ppc32 `-fPIC`
    // code through `.got2` ones, which take symbolic relocations as a GOT
    // would; only a direct access needs a copy (GNU ld and mold agree).
    // Elsewhere a scanner that marks read-only words Direct leaves AbsRef
    // alone for a word in writable data, which the loader fills by name as
    // lld and GNU ld have it: no copy, so a protected or size-less object
    // is no obstacle and the pointer is the library's own.
    let pointers = arch.is_ppc64() || arch == Arch::Ppc32;
    let symbolic_words = pointers || matches!(arch, Arch::X86_64 | Arch::X86) || symbolic_writable_words(arch);
    let copied = candidate.flags.direct() || (candidate.flags.abs_ref() && !symbolic_words);
    if candidate.symbol_type == STT_OBJECT && copied {
        if candidate.size == 0 && policy.lld {
            bail!(
                "cannot copy-relocate zero-sized object {} from a shared library",
                String::from_utf8_lossy(candidate.name)
            );
        }
        Ok(Slot::Copy)
    } else if arch == Arch::Ppc64V1 || (pointers && !candidate.flags.direct()) {
        // ELFv1 function pointers are descriptors, not call stubs. Other
        // PowerPC writable pointer words remain loader-bound; read-only
        // direct ELFv2 references use the TOC-independent canonical twin.
        Ok(if candidate.flags.plt_call() { Slot::Plt { canonical: false } } else { Slot::None })
    } else if !candidate.flags.direct()
        && (matches!(arch, Arch::X86_64 | Arch::X86) || symbolic_writable_words(arch) && candidate.flags.abs_ref())
    {
        // GNU ld's x86 rule, and lld's on every target: a pointer in
        // writable data is no reason for a canonical stub (that would break
        // pointer equality with a DSO binding its protected functions
        // locally); it stays a symbolic dynamic relocation, and a call gets
        // an ordinary PLT entry. An i386 PIE's every absolute word is one of
        // these: its PLT entries jump through %ebx, which only its own PIC
        // callers set up. The other scanners record a read-only site as
        // Direct too, which keeps its canonical stub.
        Ok(if candidate.flags.plt_call() { Slot::Plt { canonical: false } } else { Slot::AbsImport })
    } else {
        if candidate.is_import
            && candidate.symbol_type == STT_NOTYPE
            && candidate.flags.direct()
            && !candidate.flags.plt_call()
            && !(arch == Arch::M68k || arch.is_sh4())
        {
            // Neither a function, whose canonical PLT entry would stand in
            // for it, nor an object to copy: a PLT entry would hand the code
            // its stub's bytes for the data. lld refuses it too (GNU ld
            // copies zero bytes). m68k and SH-4 non-PIC code calls through
            // absolute addresses, which GNU ld (and so bald) accepts.
            return recover_direct(
                policy,
                candidate.flags,
                format!(
                    "cannot refer directly to `{}', which its shared library defines without a \
                 type, from an executable (recompile with -fPIC)",
                    String::from_utf8_lossy(candidate.name)
                ),
            );
        }
        // Address-taking references need a process-wide canonical stub. GNU's
        // RISC-V backend publishes one for every reference from a non-PIE
        // executable, a call too (but not from a PIE: a library binding the
        // function locally, -Bsymbolic, keeps its own address).
        Ok(Slot::Plt {
            canonical: takes_address(candidate.flags, arch)
                || (!policy.lld
                    && (arch.is_riscv()
                        || arch.is_loongarch()
                        || matches!(arch, Arch::S390x | Arch::M68k)
                        || arch.is_sh4())
                    && !policy.pie),
        })
    }
}

/// Does an executable's reference take an import's address, so that only a
/// canonical PLT entry can stand for a function? An absolute one does, and
/// on x86-64 a PC-relative one that is not a call (`lea f(%rip)`): lld
/// makes that entry canonical, where GNU ld refuses a PIE.
fn takes_address(flags: RefFlags, arch: Arch) -> bool {
    flags.abs_ref() || arch == Arch::X86_64 && flags.direct()
}

/// Targets whose scanners mark an executable's word in read-only data as
/// Direct, so a reference that is only AbsRef sits in writable data
/// (bald_reloc::plain_plts names the same set, with ppc32).
fn symbolic_writable_words(arch: Arch) -> bool {
    matches!(arch, Arch::S390x | Arch::Sparc64 | Arch::M68k)
        || arch.is_aarch64()
        || arch.is_loongarch()
        || arch.is_riscv()
        || arch.is_arm()
        || arch.is_sh4()
}

#[cold]
fn recover_direct(policy: ImportPolicy<'_>, flags: RefFlags, message: String) -> Result<Slot> {
    if policy.lld && policy.noinhibit_exec {
        if let Some(diagnostics) = policy.diagnostics {
            diagnostics.warn(format_args!("{message}"));
        }
        Ok(Slot::RecoveredDirect { plt_call: flags.plt_call() })
    } else {
        Err(bald_error::implementation::message(message))
    }
}

#[cfg(test)]
mod tests {
    use super::{ImportCandidate, ImportPolicy, Slot, classify_executable};
    use bald_elf_types::{Arch, STT_FUNC, STT_OBJECT, STT_TLS};
    use bald_layout_dyn_select::RefFlags;

    #[test]
    fn direct_tls_rejection_preserves_calls_and_data_copies() {
        let policy = ImportPolicy {
            retained_dsos: &[],
            ignore_data_address_equality: false,
            ignore_function_address_equality: false,
            arch: Arch::X86_64,
            shared: false,
            pie: false,
            lld: true,
            noinhibit_exec: false,
            diagnostics: None,
        };
        let candidate = |symbol_type, flags| ImportCandidate {
            name: b"import",
            symbol_type,
            size: 4,
            flags: RefFlags(flags),
            is_import: true,
        };
        assert!(classify_executable(candidate(STT_TLS, RefFlags::DIRECT), policy).is_err());
        for kind in [STT_FUNC, STT_TLS] {
            assert!(matches!(
                classify_executable(candidate(kind, RefFlags::PLT_CALL), policy),
                Ok(Slot::Plt { canonical: false })
            ));
        }
        assert!(matches!(classify_executable(candidate(STT_OBJECT, RefFlags::DIRECT), policy), Ok(Slot::Copy)));
    }
}
