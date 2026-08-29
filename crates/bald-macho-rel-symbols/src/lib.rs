//! External-symbol merging and output symbol-table construction for Mach-O -r.

use anyhow::{Result, bail};
use rustc_hash::FxHashMap;
use std::num::NonZeroU32;

use bald_macho::{N_ABS, N_EXT, N_INDR, N_SECT, N_UNDF, N_WEAK_REF, Nlist64};
use bald_macho_ids::{AtomId, InputSymbolId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_rel_support::{OutSect, Strtab, append_debug_map, indr_target};
use bald_ragged_table::RaggedTable;

const CU_RECORD: u64 = 32;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputSymbolId(NonZeroU32);

const _: [(); 4] = [(); std::mem::size_of::<Option<OutputSymbolId>>()];

impl OutputSymbolId {
    #[inline]
    fn from_index(index: usize) -> Self {
        let index = u32::try_from(index).expect("too many Mach-O output symbols");
        let encoded = index
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .expect("Mach-O output symbol index overflow");
        Self(encoded)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0.get() - 1
    }
}

struct Global {
    name: Vec<u8>,
    def: Option<InputSymbolId>,
    def_weak: bool,
    common: Option<(u64, u32)>,
    weak_ref: bool,
}

pub struct MergedGlobals<'a> {
    globals: Vec<Global>,
    global_of: FxHashMap<&'a [u8], usize>,
    demoted: Vec<InputSymbolId>,
}

impl MergedGlobals<'_> {
    pub fn demoted(&self) -> &[InputSymbolId] {
        &self.demoted
    }
}

pub fn merge<'a>(objects: &'a [MachoObject]) -> Result<MergedGlobals<'a>> {
    // --- Merge external symbols. -------------------------------------------
    let mut globals: Vec<Global> = Vec::new();
    let mut global_of: FxHashMap<&[u8], usize> = FxHashMap::default();
    // Weak definitions that LOST the merge — every reference now goes to the
    // winner, so nothing names their bodies. Which atoms those bodies are is
    // decided below; most are then left out of the output entirely.
    let mut demoted: Vec<InputSymbolId> = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            let gi = match global_of.get(name) {
                Some(&g) => g,
                None => {
                    globals.push(Global {
                        name: name.to_vec(),
                        def: None,
                        def_weak: false,
                        common: None,
                        weak_ref: true,
                    });
                    global_of.insert(name, globals.len() - 1);
                    globals.len() - 1
                }
            };
            let g = &mut globals[gi];
            if sym.is_common() {
                let align = sym.comm_align();
                g.common = Some(match g.common {
                    Some((sz, al)) => (sz.max(sym.n_value), al.max(align)),
                    None => (sym.n_value, align),
                });
            } else if sym.is_undef() {
                if sym.n_desc & N_WEAK_REF == 0 {
                    g.weak_ref = false;
                }
            } else {
                // A definition: N_SECT, N_ABS or N_INDR.
                let weak = sym.is_weak_def();
                let definition = InputSymbolId::from_indices(oi, si);
                match g.def {
                    None => {
                        g.def = Some(definition);
                        g.def_weak = weak;
                    }
                    Some(previous) => match (g.def_weak, weak) {
                        // A strong definition replaces the weak one already
                        // held, which becomes the loser.
                        (true, false) => {
                            demoted.push(previous);
                            g.def = Some(definition);
                            g.def_weak = false;
                        }
                        // Any weak definition arriving second loses, whether
                        // what it met was weak or strong.
                        (_, true) => demoted.push(definition),
                        (false, false) => bail!(
                            "duplicate symbol '{}' in {} and {}",
                            String::from_utf8_lossy(name),
                            objects[previous.object().index()].name,
                            obj.name,
                        ),
                    },
                }
            }
        }
    }

    Ok(MergedGlobals {
        globals,
        global_of,
        demoted,
    })
}

pub struct SymbolInputs<'a, 'names> {
    pub objects: &'a [MachoObject<'a>],
    pub merged: &'a MergedGlobals<'names>,
    pub place: &'a RaggedTable<Option<(OutputSectionId, u64)>>,
    pub out: &'a [OutSect],
    pub out_number: &'a [u32],
    pub carve: &'a FxHashMap<AtomId, Vec<bool>>,
}

pub struct SymbolPlan {
    pub strtab: Strtab,
    pub syms: Vec<Nlist64>,
    pub sym_map: RaggedTable<Option<OutputSymbolId>>,
}

pub fn build(inputs: SymbolInputs<'_, '_>) -> SymbolPlan {
    let SymbolInputs {
        objects,
        merged,
        place,
        out,
        out_number,
        carve,
    } = inputs;
    let globals = &merged.globals;
    let global_of = &merged.global_of;
    let demoted = &merged.demoted;
    let carved_off = |oi: usize, si: usize, off: u64| -> Option<u64> {
        let Some(rm) = carve.get(&AtomId::from_indices(oi, si)) else {
            return Some(off);
        };
        let rec = (off / CU_RECORD) as usize;
        if rm.get(rec) == Some(&true) {
            return None;
        }
        let before = rm[..rec.min(rm.len())].iter().filter(|&&x| x).count() as u64;
        Some(off - before * CU_RECORD)
    };
    // --- Build the output symbol table. ------------------------------------
    //
    // Locals first, then externals, which is the order every assembler emits
    // and the only one an LC_DYSYMTAB could describe. (ld64's own `-r` output
    // carries no LC_DYSYMTAB, and neither does this one — there is nothing
    // indirect in an object to describe — but the grouping costs nothing.)
    let mut strtab = Strtab::new();
    let mut syms: Vec<Nlist64> = Vec::new();
    // Each surviving input symbol maps to its output symbol identity.
    let mut sym_map = RaggedTable::filled(objects.iter().map(|object| object.symbols.len()), None);

    // Where a defined symbol lands: its output section number and value.
    let located = |oi: usize, si: usize, sym: &Nlist64| -> Option<(u8, u64)> {
        let isect = *objects[oi].sym_sect.get(si)? as usize;
        let sec = objects[oi].sections.get(isect)?;
        let (idx, off) = (*place[oi].get(isect)?)?;
        // The symbol's offset inside its input section, which the assembler
        // recorded as an address in the object's own space.
        let within = carved_off(oi, isect, sym.n_value.wrapping_sub(sec.addr))?;
        Some((
            out_number[idx.index()] as u8,
            out[idx.index()].addr + off + within,
        ))
    };

    append_debug_map(objects, &mut strtab, &mut syms, located);

    for (oi, obj) in objects.iter().enumerate() {
        for (si, sym) in obj.symbols.iter().enumerate() {
            // Stabs describe a debug map into files this object was built
            // from; their values are addresses that partial linking moves and
            // that only a final link can make meaningful. Dropping them is
            // what ld64 does too.
            if sym.is_stab() || sym.is_ext() {
                continue;
            }
            let mut n = *sym;
            n.n_strx = strtab.intern(obj.sym_name(sym));
            n.n_desc &= !N_WEAK_REF;
            match sym.n_type_field() {
                N_SECT => {
                    let Some((sect, value)) = located(oi, si, sym) else {
                        continue;
                    };
                    n.n_sect = sect;
                    n.n_value = value;
                }
                N_ABS => n.n_sect = 0,
                // A local undefined symbol is not a thing; anything else here
                // (N_INDR without N_EXT) has no meaning to a later link.
                _ => continue,
            }
            sym_map[oi][si] = Some(OutputSymbolId::from_index(syms.len()));
            syms.push(n);
        }
    }
    // Losers whose atom SURVIVED — because something still pointed at it, or
    // because its section could not be cut (no MH_SUBSECTIONS_VIA_SYMBOLS, or
    // a relocation named it in a way that pinned it whole). Those bodies are
    // still here, so they get a LOCAL symbol: under MH_SUBSECTIONS_VIA_SYMBOLS
    // a subsection starts at a symbol, and without one the body fuses onto the
    // atom before it and no later -dead_strip can remove it.
    //
    // Deliberately NOT entered into `sym_map`: references keep going to the
    // winner, which is what makes these bodies dead in the first place.
    // `located` returns None for the ones that were left out, which is how
    // they are skipped here.
    for &symbol_id in demoted {
        let oi = symbol_id.object().index();
        let si = symbol_id.symbol().index();
        let sym = &objects[oi].symbols[si];
        let Some((sect, value)) = located(oi, si, sym) else {
            continue;
        };
        syms.push(Nlist64 {
            n_strx: strtab.intern(objects[oi].sym_name(sym)),
            // Local, and never dead-strip-exempt: the whole point is that a
            // final link may drop it.
            n_type: N_SECT,
            n_sect: sect,
            n_desc: 0,
            n_value: value,
        });
    }

    let first_global = syms.len();
    for g in globals.iter() {
        let strx = strtab.intern(&g.name);
        let n = match g.def {
            Some(symbol_id) => {
                let oi = symbol_id.object().index();
                let si = symbol_id.symbol().index();
                let sym = &objects[oi].symbols[si];
                let mut n = *sym;
                n.n_strx = strx;
                n.n_desc &= !N_WEAK_REF;
                match sym.n_type_field() {
                    N_SECT => match located(oi, si, sym) {
                        Some((sect, value)) => {
                            n.n_sect = sect;
                            n.n_value = value;
                        }
                        None => {
                            n.n_type = N_UNDF | N_EXT;
                            n.n_sect = 0;
                            n.n_value = 0;
                        }
                    },
                    N_ABS => n.n_sect = 0,
                    N_INDR => {
                        // n_value is a string offset, not an address: the
                        // target name has to be re-interned or it would point
                        // into the merged table at random.
                        let target = indr_target(&objects[oi], sym);
                        n.n_sect = 0;
                        n.n_value = strtab.intern(target) as u64;
                    }
                    _ => {
                        n.n_sect = 0;
                        n.n_value = 0;
                    }
                }
                n
            }
            None => match g.common {
                // A common stays common: which section it is allocated in is
                // the final link's decision, not this one's.
                Some((size, align)) => Nlist64 {
                    n_strx: strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: 0,
                    n_desc: (align as u16) << 8,
                    n_value: size,
                },
                None => Nlist64 {
                    n_strx: strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: 0,
                    n_desc: if g.weak_ref { N_WEAK_REF } else { 0 },
                    n_value: 0,
                },
            },
        };
        syms.push(n);
    }
    // Point each object's external symbols at the merged global entry.
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() || !sym.is_ext() {
                continue;
            }
            let name = obj.sym_name(sym);
            if name.is_empty() {
                continue;
            }
            if let Some(&gi) = global_of.get(name) {
                sym_map[oi][si] = Some(OutputSymbolId::from_index(first_global + gi));
            }
        }
    }

    SymbolPlan {
        strtab,
        syms,
        sym_map,
    }
}
