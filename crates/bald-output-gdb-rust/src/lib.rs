//! Complete name discovery for otherwise unindexed Rust compilation units.
//!
//! These transient GNU-format contributions feed the existing index builder.
//! Unsupported languages, split units, imports and unresolved origin chains
//! decline the entire supplement, never publish a partial symbol index.

use anyhow::{Context, Result, bail};
use bald_binary_read::endian::Endian;
use bald_output_gdb_units::{DebugSections, Unit};
use gimli::{Dwarf, EndianSlice, RunTimeEndian};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

mod names;
#[cfg(test)]
mod tests;
mod units;

/// Additional string sections used only by direct DIE name discovery.
pub struct Strings<'a> {
    pub strings: &'a [u8],
    pub offsets: &'a [u8],
    pub line_strings: &'a [u8],
    pub lines: &'a [u8],
}

/// One complete synthetic contribution for each otherwise uncovered unit.
pub struct Contribution {
    pub unit_offset: u64,
    pub names: Vec<u8>,
    pub types: Vec<u8>,
    /// Qualified DW_AT_main_subprogram name for GDB's version-9 shortcut.
    pub main: Option<Vec<u8>>,
}

/// An all-or-nothing supplement, or the precise reason it was declined.
pub enum Discovery {
    Complete(Vec<Contribution>),
    Unsupported(String),
}

struct Node<'a> {
    offset: u64,
    unit: u64,
    parent: Option<usize>,
    origin: Option<u64>,
    name: Option<&'a [u8]>,
    linkage: Option<&'a [u8]>,
    external: bool,
    main: bool,
    scope: bool,
    namespace: bool,
    kind: Option<u8>,
    index_children: bool,
}

type Read<'a> = EndianSlice<'a, RunTimeEndian>;

/// Decline unless every requested unit can be indexed completely.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn discover(sections: &DebugSections<'_>, strings: &Strings<'_>, missing: &[Unit]) -> Result<Discovery> {
    let endian = match sections.endian {
        Endian::Little => RunTimeEndian::Little,
        Endian::Big => RunTimeEndian::Big,
    };
    let dwarf = Dwarf::load(|id| -> Result<Read<'_>> {
        let bytes = match id {
            gimli::SectionId::DebugInfo => sections.info,
            gimli::SectionId::DebugAbbrev => sections.abbrev,
            gimli::SectionId::DebugStr => strings.strings,
            gimli::SectionId::DebugStrOffsets => strings.offsets,
            gimli::SectionId::DebugLineStr => strings.line_strings,
            gimli::SectionId::DebugLine => strings.lines,
            gimli::SectionId::DebugAddr => sections.addr,
            _ => &[],
        };
        Ok(EndianSlice::new(bytes, endian))
    })?;
    // Indexed collection preserves CU order and chooses the first unsupported
    // unit deterministically. Local parent indices are rebased only after the
    // independent parsers join; absolute origin offsets never change.
    let parsed: Vec<_> = missing.par_iter().with_max_len(1).map(|unit| units::decode(&dwarf, unit)).collect();
    let mut batches = Vec::with_capacity(parsed.len());
    for batch in parsed {
        match batch? {
            units::Parsed::Nodes(nodes) => batches.push(nodes),
            units::Parsed::Unsupported(reason) => return Ok(Discovery::Unsupported(reason)),
        }
    }
    names::encode(&Forest::new(batches)?, missing, sections.endian)
}

/// Every unit's DIEs in CU order, addressed by global index without
/// concatenating them: millions of DIEs make one copy a large stall.
struct Forest<'a> {
    batches: Vec<Vec<Node<'a>>>,
    /// The global index of each batch's first DIE.
    starts: Vec<usize>,
    /// Each non-empty batch's first DIE offset, for offset lookups.
    firsts: Vec<(u64, usize)>,
    /// An offset index, only when offsets are not strictly increasing.
    map: Option<FxHashMap<u64, usize>>,
}

impl<'a> Forest<'a> {
    fn new(mut batches: Vec<Vec<Node<'a>>>) -> Result<Self> {
        let mut starts = Vec::with_capacity(batches.len());
        let mut count = 0usize;
        for batch in &batches {
            starts.push(count);
            count = count.checked_add(batch.len()).context("Rust DIE count overflows usize")?;
        }
        // Local parent indices are rebased now that every unit has parsed.
        (batches.par_iter_mut().zip(&starts)).for_each(|(batch, &base)| {
            for node in batch {
                node.parent = node.parent.map(|parent| base + parent);
            }
        });
        let firsts: Vec<(u64, usize)> = (batches.iter().enumerate())
            .filter_map(|(index, batch)| batch.first().map(|node| (node.offset, index)))
            .collect();
        let increasing = batches.par_iter().all(|batch| batch.windows(2).all(|pair| pair[0].offset < pair[1].offset))
            && firsts.windows(2).all(|pair| batches[pair[0].1].last().is_some_and(|last| last.offset < pair[1].0));
        let mut forest = Self { batches, starts, firsts, map: None };
        if !increasing {
            let map: FxHashMap<_, _> = (0..count).map(|index| (forest.node(index).offset, index)).collect();
            if map.len() != count {
                bail!("duplicate Rust DIE offsets")
            }
            forest.map = Some(map);
        }
        Ok(forest)
    }

    fn len(&self) -> usize {
        self.starts.last().map_or(0, |&start| start + self.batches.last().map_or(0, Vec::len))
    }

    fn node(&self, index: usize) -> &Node<'a> {
        let batch = self.starts.partition_point(|&start| start <= index) - 1;
        &self.batches[batch][index - self.starts[batch]]
    }

    /// The global index of the DIE at `offset`.
    fn index_of(&self, offset: u64) -> Option<usize> {
        if let Some(map) = &self.map {
            return map.get(&offset).copied();
        }
        let &(_, batch) =
            self.firsts.get(self.firsts.partition_point(|&(first, _)| first <= offset).checked_sub(1)?)?;
        let local = self.batches[batch].binary_search_by_key(&offset, |node| node.offset).ok()?;
        Some(self.starts[batch] + local)
    }
}
