//! LLVMgold omits COMMON sizes from its plugin-ABI declarations.

use crate::{Policy, reader::Reader};
use anyhow::{Context, Result, ensure};
use bald_llvm_irsymtab::{bitstream, has_symbol_layout, range, word};
use bald_lto_abi::{LDPK_COMMON, PluginSym};
use rustc_hash::FxHashMap;

fn sizes<'a>(table: &[u8], strings: &'a [u8]) -> Result<Option<FxHashMap<&'a [u8], u64>>> {
    if !has_symbol_layout(table) {
        return Ok(None);
    }
    let symbols = range(table, 28, table, 24)?;
    let mut uncommon = range(table, 36, table, 24)?.as_chunks::<24>().0.iter();
    let mut sizes = FxHashMap::default();
    for symbol in symbols.as_chunks::<24>().0.iter() {
        let flags = word(symbol, 20)?;
        // Every uncommon row advances the cursor, including local/format symbols.
        let extra = if flags & (1 << 2) != 0 {
            Some(uncommon.next().context("missing LLVM uncommon symbol row")?)
        } else {
            None
        };
        if flags & (1 << 5) != 0 && flags & (1 << 10) != 0 && flags & (1 << 11) == 0 {
            let extra = extra.context("LLVM COMMON has no size metadata")?;
            sizes.insert(range(symbol, 0, strings, 1)?, word(extra, 0)? as u64);
        }
    }
    Ok(Some(sizes))
}

fn fill(symbols: &mut [PluginSym], table: &[u8], strings: &[u8]) -> Result<bool> {
    let Some(sizes) = sizes(table, strings)? else { return Ok(false) };
    if symbols.iter().filter(|s| s.kind == LDPK_COMMON).any(|s| !sizes.contains_key(s.name.as_slice())) {
        return Ok(false);
    }
    for symbol in symbols.iter_mut().filter(|s| s.kind == LDPK_COMMON) {
        symbol.size = sizes[symbol.name.as_slice()];
    }
    Ok(true)
}

impl Policy {
    /// Called only after a claim reports a zero-sized COMMON in LLD personality.
    pub fn complete_common_sizes(&mut self, data: &[u8], symbols: &mut [PluginSym]) -> Result<()> {
        // Partial ThinLTO links need the same largest-COMMON owner as final
        // links. LLVMgold reports zero for every module through the plugin ABI.
        if let Ok(tables) = bitstream::extract(data)
            && fill(symbols, tables.symbols, tables.strings).unwrap_or(false)
        {
            return Ok(());
        }
        // Missing/unsupported serialized metadata uses the matching LLVM reader.
        if self.reader.is_none() {
            self.reader = Some(Reader::open(&self.plugin)?);
        }
        let (table, strings) = self.reader.as_ref().unwrap().tables(data)?;
        ensure!(fill(symbols, &table, &strings)?, "LLVM COMMON size metadata disagrees with plugin symbols");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_binary_read::endian::{ByteOrder, Le};
    #[test]
    fn uncommon_rows_include_locals_and_section_metadata_before_common_sizes() {
        for version in [3u32, 4] {
            let mut table = vec![0u8; 76 + 6 * 24];
            let put = |table: &mut [u8], at, value: u32| Le::put_at::<u32>(table, at, value);
            for (at, value) in [(0, version), (28, 76), (32, 3), (36, 148), (40, 3)] {
                put(&mut table, at, value);
            }
            for (index, flags) in [(0, 1 << 2), (1, (1 << 2) | (1 << 10)), (2, (1 << 2) | (1 << 5) | (1 << 10))] {
                put(&mut table, 76 + index * 24 + 20, flags);
            }
            put(&mut table, 76 + 2 * 24 + 4, 5);
            put(&mut table, 148, 123);
            put(&mut table, 148 + 24, 77);
            put(&mut table, 148 + 48, 256);
            assert_eq!(sizes(&table, b"table").unwrap().unwrap()[b"table".as_slice()], 256);
            put(&mut table, 148 + 48, 0);
            assert_eq!(sizes(&table, b"table").unwrap().unwrap()[b"table".as_slice()], 0);
            table.truncate(148 + 48);
            assert!(sizes(&table, b"table").is_err());
        }
        assert!(sizes(&[], &[]).unwrap().is_none());
    }
}
