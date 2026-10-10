//! How an executable or shared library binds each symbol it imports: a
//! PLT entry, a GOT slot, a copy relocation or a symbolic word.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_elf::{Arch, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_layout_dyn_select::{EffectiveDynamic, RefFlags};
use bald_layout_types::{CopyRelocation, GlobalSet, PltSlotId};
use bald_resolve_types::{Definition, Resolution};

use bald_layout_dyn_strings::base::dynamic_metadata;

struct ImportCandidate<'a> {
    name: &'a [u8],
    symbol_type: u8,
    size: u64,
    flags: RefFlags,
}

#[derive(Clone, Copy)]
pub struct ImportPolicy<'a> {
    pub arch: Arch,
    pub shared: bool,
    pub pie: bool,
    pub diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
}

pub struct ClassifiedImports {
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
}

enum Slot {
    None,
    Plt { canonical: bool },
    Copy,
    AbsImport,
}

pub fn classify(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    policy: ImportPolicy<'_>,
    import_flags: &bald_layout_dyn_select::ImportFlags,
    import_order: &[GlobalId],
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
) -> Result<ClassifiedImports> {
    // Large shared links import over a million symbols; each needs two hash
    // lookups, so classify them in parallel and keep only the assembly serial.
    let outcomes: Vec<Result<Outcome>> = import_order
        .par_iter()
        .map(|&global_index| {
            let flags = import_flags[&global_index];
            let global = &resolution.globals[global_index.index()];
            if matches!(global.def, Definition::WeakUndef) {
                // An executable calling a weak name the loader may still
                // bind gets a PLT entry for the call, as with ld and lld. It
                // is not canonical: the symbol's link-time value stays 0, so
                // `if (&hook)` still reads the loader's answer.
                if !policy.shared && (flags.direct() || flags.plt_call()) {
                    return Ok(Outcome::Import {
                        got: flags.got(),
                        slot: Slot::Plt { canonical: false },
                    });
                }
                return Ok(if flags.got() {
                    Outcome::Got
                } else {
                    Outcome::Skip
                });
            }
            let (symbol_type, size, is_import) =
                match dynamic_metadata(global_index, resolution, effective) {
                    Some(metadata) => (metadata.sym_type, metadata.size, true),
                    None => match global.def {
                        Definition::Section(reference) => {
                            let symbol =
                                &files[reference.file.index()].symbols[reference.sym.index()];
                            (symbol.sym_type(), symbol.st_size, false)
                        }
                        Definition::Common { size, .. } => (STT_OBJECT, size, false),
                        // A script or --defsym symbol a shared library
                        // exports is as interposable as an object's: its GOT slot is the
                        // loader's to fill.
                        Definition::LinkerDefined | Definition::Absolute(_) => {
                            (STT_NOTYPE, 0, false)
                        }
                        _ => return Ok(Outcome::Skip),
                    },
                };
            if flags.tls() {
                return Ok(Outcome::Skip);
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
                    ImportCandidate {
                        name: global.name,
                        symbol_type,
                        size,
                        flags,
                    },
                    policy.arch,
                )?;
                match slot {
                    // An i386 PIE's PLT entries jump through %ebx, which only
                    // PIC callers set up: non-PIC code's call there (or
                    // address built from it) crashes. lld refuses it too.
                    Slot::Plt { .. }
                        if policy.pie && policy.arch == Arch::X86 && flags.direct() =>
                    {
                        bail!(
                            "symbol '{}' cannot be preempted; recompile with -fPIE",
                            String::from_utf8_lossy(global.name)
                        )
                    }
                    Slot::Plt { canonical: true } => canonical_unless_protected(
                        dsos,
                        resolution,
                        effective,
                        (global_index, flags),
                        policy,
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
            Ok(Outcome::Import {
                got: flags.got(),
                slot,
            })
        })
        .collect();
    let mut imports = ClassifiedImports {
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
                Ok(Outcome::Import {
                    slot: Slot::Plt { .. },
                    ..
                })
            )
        })
        .count();
    imports.plt_map.reserve(plt_count);
    imports.plt_syms.reserve(plt_count);
    for (&global_index, outcome) in import_order.iter().zip(outcomes) {
        let (got, slot) = match outcome? {
            Outcome::Skip => continue,
            Outcome::Got => (true, Slot::None),
            Outcome::Import { got, slot } => (got, slot),
        };
        if got {
            imports.glob_dat.push(global_index);
        }
        match slot {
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
            Slot::Copy => imports.copies.push(CopyRelocation {
                global: global_index,
                duplicate: false,
                address: 0,
            }),
            Slot::AbsImport => imports.abs_imports.push(global_index),
        }
    }
    imports.canonical_plts = GlobalSet::from_indices(canonical, resolution.globals.len());
    Ok(imports)
}

/// A canonical PLT entry gives a function its process-wide address, which
/// a library binding the function locally (STV_PROTECTED) would not use:
/// an address taken that way is refused, as by lld ("cannot preempt
/// symbol") and GNU ld; a RISC-V call alone takes an ordinary entry. On
/// m68k and SH-4, which lld lacks, non-PIC code calls through an absolute
/// address too, which GNU ld accepts with a warning, and so does this.
fn canonical_unless_protected(
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    (global_index, flags): (GlobalId, RefFlags),
    policy: ImportPolicy<'_>,
) -> Result<Slot> {
    let name = resolution.globals[global_index.index()].name;
    let Some(dso) = dynamic_metadata(global_index, resolution, effective)
        .and_then(|metadata| metadata.source.dso())
        .map(|dso| &dsos[dso.index()])
        .filter(|dso| dso.defs.get(name).is_some_and(|symbol| symbol.protected))
    else {
        return Ok(Slot::Plt { canonical: true });
    };
    if !flags.abs_ref() {
        return Ok(Slot::Plt { canonical: false });
    }
    if policy.arch == Arch::M68k || policy.arch.is_sh4() {
        if let Some(diagnostics) = policy.diagnostics {
            diagnostics.warn(format_args!(
                "direct reference to protected function `{}' in `{}' may break pointer equality",
                String::from_utf8_lossy(name),
                dso.name
            ));
        }
        return Ok(Slot::Plt { canonical: true });
    }
    bail!(
        "cannot preempt symbol `{}': non-PIC code takes the address of a protected function \
         in {} (recompile with -fPIC)",
        String::from_utf8_lossy(name),
        dso.name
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

fn classify_executable(candidate: ImportCandidate<'_>, arch: Arch) -> Result<Slot> {
    // ppc64 code reaches data through `.toc` pointers, and ppc32 `-fPIC`
    // code through `.got2` ones, which take symbolic relocations as a GOT
    // would; only a direct access needs a copy (GNU ld and mold agree).
    // Elsewhere a scanner that marks read-only words Direct leaves AbsRef
    // alone for a word in writable data, which the loader fills by name as
    // lld and GNU ld have it: no copy, so a protected or size-less object
    // is no obstacle and the pointer is the library's own.
    let pointers = arch.is_ppc64() || arch == Arch::Ppc32;
    let symbolic_words =
        pointers || matches!(arch, Arch::X86_64 | Arch::X86) || symbolic_writable_words(arch);
    let copied = candidate.flags.direct() || (candidate.flags.abs_ref() && !symbolic_words);
    if candidate.symbol_type == STT_OBJECT && copied {
        if candidate.size == 0 {
            bail!(
                "cannot copy-relocate zero-sized object {} from a shared library",
                String::from_utf8_lossy(candidate.name)
            );
        }
        Ok(Slot::Copy)
    } else if arch.is_ppc64() || (pointers && !candidate.flags.direct()) {
        // A ppc64 PLT stub is no function's address: it saves r2 for a caller
        // that reloads it, and reads the target through this module's TOC. An
        // address-taking reference gets a symbolic relocation instead, and
        // so does a ppc32 `.got2` word; only an address built from halves
        // (non-PIC code) needs a canonical entry there.
        Ok(if candidate.flags.plt_call() {
            Slot::Plt { canonical: false }
        } else {
            Slot::None
        })
    } else if !candidate.flags.direct()
        && (matches!(arch, Arch::X86_64 | Arch::X86)
            || symbolic_writable_words(arch) && candidate.flags.abs_ref())
    {
        // GNU ld's x86 rule, and lld's on every target: a pointer in
        // writable data is no reason for a canonical stub (that would break
        // pointer equality with a DSO binding its protected functions
        // locally); it stays a symbolic dynamic relocation, and a call gets
        // an ordinary PLT entry. An i386 PIE's every absolute word is one of
        // these: its PLT entries jump through %ebx, which only its own PIC
        // callers set up. The other scanners record a read-only site as
        // Direct too, which keeps its canonical stub.
        Ok(if candidate.flags.plt_call() {
            Slot::Plt { canonical: false }
        } else {
            Slot::AbsImport
        })
    } else {
        // Address-taking references need a process-wide canonical stub. GNU's
        // RISC-V backend publishes one for every non-weak reference.
        Ok(Slot::Plt {
            canonical: candidate.flags.abs_ref() || arch.is_riscv(),
        })
    }
}

/// Targets whose scanners mark an executable's word in read-only data as
/// Direct, so a reference that is only AbsRef sits in writable data
/// (bald_reloc::plain_plts names the same set, with ppc32).
fn symbolic_writable_words(arch: Arch) -> bool {
    matches!(arch, Arch::S390x | Arch::Sparc64 | Arch::M68k)
        || arch.is_aarch64()
        || arch.is_riscv()
        || arch.is_arm()
        || arch.is_sh4()
}
