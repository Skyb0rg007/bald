//! COMDAT ownership before LTO and after removal of every winning member.
pub mod object;

use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::FileRef;
use bald_lto_abi::PluginSym;
use rustc_hash::{FxHashMap, FxHashSet};

/// An input's place in link order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// Its input position (exact load rank when LLD recorded one).
    pub index: usize,
    /// For an archive member that is extracted, when (from 1); else 0.
    pub extracted: u32,
}

impl Place {
    pub fn at(index: usize) -> Self {
        Self { index, extracted: 0 }
    }

    /// Whether this input's definition beats an equal one of `other`'s: two
    /// extracted archive members go in extraction order, as GNU ld and lld
    /// load them, and anything else in the recorded input order.
    pub fn before(self, other: Self) -> bool {
        if self.extracted != 0 && other.extracted != 0 {
            self.extracted < other.extracted
        } else {
            self.index < other.index
        }
    }
}

pub struct NativeInput<'a> {
    pub position: Place,
    pub object: FileRef<'a>,
}
pub struct IrInput<'a> {
    pub position: Place,
    pub symbols: &'a [PluginSym],
    pub keys: &'a [(usize, Vec<u8>)],
}
impl<'a> IrInput<'a> {
    pub(crate) fn key(&self, symbol: usize) -> &'a [u8] {
        self.keys
            .binary_search_by_key(&symbol, |(index, _)| *index)
            .map_or_else(|_| self.symbols[symbol].name.as_slice(), |at| self.keys[at].1.as_slice())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Native { input: usize, group: usize },
    Ir { input: usize, symbol: usize },
}
#[derive(Clone, Copy)]
struct Owner {
    position: Place,
    origin: Origin,
    native: bool,
}

pub struct Selection {
    owners: FxHashMap<(u64, u32), Owner>,
    lost_ir: Vec<Vec<bool>>,
    // Conservative filter: all short IR signature lengths, even losers.
    // Longer names always take the full lookup, so no length is truncated.
    ir_lengths: [u64; 4],
}
impl Selection {
    pub fn new(keys: &NameHashKeys, native: &[NativeInput<'_>], ir: &[IrInput<'_>], lld: bool) -> Result<Self> {
        Self::new_ordered(keys, native, ir, lld, None)
    }
    /// Group ownership follows exact input loading even where ordinary GNU
    /// symbol resolution still uses physical input positions. Keep identities
    /// unchanged so later native masks name the same original input.
    pub fn new_ordered(
        keys: &NameHashKeys,
        native: &[NativeInput<'_>],
        ir: &[IrInput<'_>],
        lld: bool,
        ranks: Option<&[usize]>,
    ) -> Result<Self> {
        let position = |place: Place| ranks.map_or(place, |ranks| Place::at(ranks[place.index]));
        let mut owners: FxHashMap<(u64, u32), Owner> = FxHashMap::default();
        let mut add = |key, candidate: Owner| {
            let owner = owners.entry(key).or_insert(candidate);
            let native = owner.native || candidate.native;
            if candidate.position.before(owner.position) {
                *owner = candidate;
            }
            owner.native = native;
        };
        for file in native {
            for (group, record) in file.object.comdat_groups.iter().enumerate().filter(|(_, g)| g.comdat) {
                add(
                    (record.confirm, record.sig_len),
                    Owner {
                        position: position(file.position),
                        native: true,
                        origin: Origin::Native { input: file.position.index, group },
                    },
                );
            }
        }
        let mut ir_lengths = [0u64; 4];
        for (input, file) in ir.iter().enumerate() {
            for (symbol, _) in file.symbols.iter().enumerate().filter(|(_, s)| s.has_comdat) {
                let name = file.key(symbol);
                let length = u32::try_from(name.len()).map_err(|e| int_context(e, "LTO COMDAT key exceeds u32"))?;
                if name.len() < 256 {
                    ir_lengths[name.len() / 64] |= 1u64 << (name.len() % 64);
                }
                add(
                    (name_confirm(keys, name), length),
                    Owner { position: position(file.position), native: false, origin: Origin::Ir { input, symbol } },
                );
            }
        }
        let mut ir_names: FxHashMap<usize, FxHashMap<&[u8], usize>> = FxHashMap::default();
        let lost_ir = ir
            .iter()
            .enumerate()
            .map(|(input, file)| {
                file.symbols
                    .iter()
                    .enumerate()
                    .map(|(symbol, record)| {
                        if !record.has_comdat {
                            return false;
                        }
                        let name = file.key(symbol);
                        let owner = owners[&(name_confirm(keys, name), name.len() as u32)];
                        match owner.origin {
                            Origin::Native { .. } => true,
                            Origin::Ir { input: kept, .. } if kept == input => false,
                            Origin::Ir { .. } if !lld => true,
                            Origin::Ir { input: kept, .. } => {
                                // LLD merges disjoint members of IR groups.
                                // Only overlapping members lose to the owner.
                                let names = ir_names.entry(kept).or_insert_with(|| {
                                    ir[kept]
                                        .symbols
                                        .iter()
                                        .enumerate()
                                        .map(|(index, symbol)| (symbol.name.as_slice(), index))
                                        .collect()
                                });
                                names.get(record.name.as_slice()).is_some_and(|&index| {
                                    ir[kept].symbols[index].has_comdat && ir[kept].key(index) == name
                                })
                            }
                        }
                    })
                    .collect()
            })
            .collect();
        Ok(Self { owners, lost_ir, ir_lengths })
    }
    pub fn ir_signature(&self, keys: &NameHashKeys, name: &[u8]) -> bool {
        if name.len() < 256 && self.ir_lengths[name.len() / 64] & (1u64 << (name.len() % 64)) == 0 {
            return false;
        }
        self.owners
            .get(&(name_confirm(keys, name), name.len() as u32))
            .is_some_and(|owner| matches!(owner.origin, Origin::Ir { .. }))
    }
    pub fn ir_lost(&self, input: usize, symbol: usize) -> bool {
        self.lost_ir[input][symbol]
    }
    /// Native groups already beaten by prevailing IR must not claim ownership
    /// again merely because backend objects are appended for physical layout.
    pub fn native_ir_mask(&self, object: FileRef<'_>) -> Option<Vec<bool>> {
        let mut mask = None;
        for group in object.comdat_groups.iter().filter(|group| group.comdat) {
            if self
                .owners
                .get(&(group.confirm, group.sig_len))
                .is_some_and(|owner| matches!(owner.origin, Origin::Ir { .. }))
            {
                let mask = mask.get_or_insert_with(|| vec![false; object.sections.len()]);
                for member in group.members {
                    mask[member.index()] = true;
                }
            }
        }
        mask
    }
    pub fn native_lost(&self, file: &NativeInput<'_>) -> bool {
        file.object.comdat_groups.iter().enumerate().any(|(group, record)| {
            record.comdat
                && self.owners[&(record.confirm, record.sig_len)].origin
                    != (Origin::Native { input: file.position.index, group })
        })
    }
    pub fn native_mask(&self, file: NativeInput<'_>) -> Result<Option<Vec<bool>>> {
        let mut mask: Option<Vec<bool>> = None;
        for (group, record) in file.object.comdat_groups.iter().enumerate().filter(|(_, g)| g.comdat) {
            let owner = self.owners[&(record.confirm, record.sig_len)];
            if owner.origin == (Origin::Native { input: file.position.index, group }) {
                continue;
            }
            let mask = mask.get_or_insert_with(|| vec![false; file.object.sections.len()]);
            for section in record.members {
                *mask.get_mut(section.index()).context("LTO COMDAT member section is out of range")? = true;
            }
        }
        Ok(mask)
    }
    pub fn missing<'a>(&self, generated: &[FileRef<'_>], ir: &[IrInput<'a>]) -> Vec<&'a [u8]> {
        let present: FxHashSet<_> = generated
            .iter()
            .flat_map(|file| file.comdat_groups.iter())
            .filter(|group| group.comdat)
            .map(|group| (group.confirm, group.sig_len))
            .collect();
        let mut missing: Vec<_> = self
            .owners
            .iter()
            .filter_map(|(key, owner)| {
                if !owner.native || present.contains(key) {
                    return None;
                }
                let Origin::Ir { input, symbol } = owner.origin else {
                    return None;
                };
                Some(ir[input].key(symbol))
            })
            .collect();
        missing.sort_unstable();
        missing
    }
}
