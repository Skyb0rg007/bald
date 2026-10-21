//! Source ownership is collected only while native auto-import state is requested.
use super::Entry;
use anyhow::{Context, Result, ensure};
use bald_pe_image_layout::symbols::Symbols;
use bald_pe_incr_ordered_state::symbol_key;
use bald_pe_incr_pseudo_state::aliases::Alias;
use bald_pe_incr_pseudo_state::{Site, Table};
use bald_pe_write_prepare::Prepared;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Recorder<'a> {
    rows: BTreeMap<u32, Vec<Site>>,
    imports: FxHashMap<&'a str, u128>,
    aliases: Vec<Alias>,
}
pub(super) struct Source<'a> {
    pub owner: u32,
    pub source: u128,
    pub section: u128,
    pub offset: u32,
    pub bits: u32,
    pub ordinal: u32,
    pub import: &'a str,
}
impl<'a> Recorder<'a> {
    fn import_key(&mut self, name: &'a str) -> u128 {
        *self
            .imports
            .entry(name)
            .or_insert_with(|| symbol_key(format!("__imp_{name}").as_bytes()))
    }
    pub fn aliases(&mut self, imported: &FxHashMap<&[u8], &'a str>) {
        let aliases = imported
            .iter()
            .map(|(&name, &base)| Alias {
                source: symbol_key(name),
                base: symbol_key(base.as_bytes()),
                import: self.import_key(base),
                owned: true,
                pinned: false,
            })
            .collect();
        self.aliases = aliases;
    }

    pub fn capture(&mut self, source: Source<'a>) {
        let import = self.import_key(source.import);
        self.rows.entry(source.owner).or_default().push(Site {
            import,
            source: source.source,
            section: source.section,
            offset: source.offset,
            bits: source.bits,
            rva: 0,
            ordinal: source.ordinal,
        });
    }
    pub fn finish(
        mut self,
        entries: &[Entry<'_>],
        prepared: &Prepared<'_>,
        owned: u8,
    ) -> Result<Vec<u8>> {
        let (out, offset, size) = prepared
            .runtime_pseudo_reloc
            .context("missing recorded pseudo-relocation table")?;
        ensure!(
            self.rows.values().map(Vec::len).sum::<usize>() == entries.len(),
            "pseudo-relocation source count changed"
        );
        for (site, entry) in self.rows.values_mut().flatten().zip(entries) {
            site.rva = u32::try_from(
                prepared.outsecs[entry.out.index()]
                    .rva
                    .checked_add(entry.offset)
                    .context("pseudo-relocation source RVA overflows")?,
            )?;
        }
        let used = u32::try_from(entries.len())?;
        ensure!(
            size == 12 + u64::from(used) * 12,
            "pseudo-relocation table extent changed"
        );
        let rva = u32::try_from(
            prepared.outsecs[out.index()]
                .rva
                .checked_add(offset)
                .context("pseudo-relocation table RVA overflows")?,
        )?;
        bald_pe_incr_pseudo_state::record_with_aliases(
            Table {
                output: u32::try_from(out.index())?,
                rva,
                used,
                capacity: used,
            },
            [
                symbol_key(b"__RUNTIME_PSEUDO_RELOC_LIST__"),
                symbol_key(b"__RUNTIME_PSEUDO_RELOC_LIST_END__"),
            ],
            owned,
            &self.rows,
            &self.aliases,
        )
        .context("invalid pseudo-relocation ownership record")
    }
}

/// Capture namespace ownership before GNU emulation inserts fallback bounds.
/// Input absolute and section definitions both override GNU fallbacks.
pub(super) fn ownership(symbols: &Symbols<'_>, gnu: bool) -> u8 {
    let mut owned = 15;
    if gnu {
        for (bit, name) in [
            (4, b"__rt_psrelocs_start".as_slice()),
            (5, b"__rt_psrelocs_end"),
            (6, b"__rt_psrelocs_size"),
        ] {
            if !symbols.definitions.contains_key(name) && !symbols.absolutes.contains_key(name) {
                owned |= 1 << bit;
            }
        }
    }
    owned
}
