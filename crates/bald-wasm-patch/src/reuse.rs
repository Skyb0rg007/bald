//! Dependency identity of an individual relocation transform. This reads
//! bindings, not relocated output: a hit bypasses the transformation itself.
use crate::Patcher;
use bald_relink_reuse::Key;
use bald_wasm_compress::compress::locations::Locations;
use bald_wasm_object::object::Chunk;
impl<R: Fn((usize, usize)) -> (usize, usize), S: Fn(u64) -> bool> Patcher<'_, '_, R, S> {
    pub(super) fn reuse_key(
        &self,
        oi: usize,
        chunk: &Chunk<'_>,
        data: Option<usize>,
        tombstone: Option<u64>,
        code: &Locations,
        input: &[u8],
    ) -> [u8; 16] {
        // The fixed header already grows a default key to 192 bytes. Reserve
        // that same capacity up front and preserve its later growth sequence.
        let mut key = Key::with_capacity(192);
        key.bytes(b"wasm-relocation-transform-v3");
        key.bytes(input);
        key.word(u64::from(chunk.tls));
        key.optional(tombstone);
        key.optional(data.and_then(|di| self.data_addrs[oi][di]));
        for word in [
            self.address_limit,
            u64::from(self.opts.pic()),
            u64::from(self.opts.multithreaded()),
            u64::from(self.opts.import_dynamic),
            u64::from(self.opts.merge_data_segments),
        ] {
            key.word(word);
        }
        for relocation in self.objects[oi].relocs(chunk) {
            if matches!(relocation.kind, 21 | 25)
                || tombstone.is_some()
                    && self.opts.multithreaded()
                    && matches!(relocation.kind, 5 | 16)
            {
                key.word(self.tls_base);
            }
            if matches!(relocation.kind, 12 | 24) {
                key.word(self.opts.table_base);
            }
            key.word(u64::from(relocation.kind));
            key.word(relocation.offset as u64);
            key.word(u64::from(relocation.index));
            key.word(relocation.addend as u64);
            if relocation.kind == 6 {
                key.word(u64::from(self.type_maps[oi][relocation.index()]));
                continue;
            }
            let source = &self.objects[oi].symbols[relocation.index()];
            let target = (self.resolve)((oi, relocation.index()));
            let object = &self.objects[target.0];
            let symbol = &object.symbols[target.1];
            key.bytes(symbol.name.as_bytes());
            key.word(u64::from(symbol.kind));
            key.word(u64::from(symbol.flags));
            key.word(symbol.offset);
            key.optional(self.values.get(&target).copied());
            key.optional(self.got.get(&target).map(|&v| u64::from(v)));
            key.optional(self.dynamic_got.get(&target).map(|&v| u64::from(v)));
            key.optional(self.synthetic_global_indices.get(symbol.name).copied());
            if let Some(&value) = self.values.get(&target) {
                key.optional(self.table_ids.get(value).copied());
                key.word(u64::from((self.is_stub)(value)));
            }
            if symbol.kind == 1 && !symbol.undefined() && !symbol.common() && !symbol.absolute() {
                let index = symbol.index as usize;
                key.word(u64::from(object.data[index].tls));
                key.word(u64::from(object.data_strings[index]));
                let address =
                    u64::try_from(i128::from(symbol.offset) + i128::from(relocation.addend))
                        .ok()
                        .and_then(|offset| self.strings.address((target.0, index), offset));
                key.optional(address);
            }
            if matches!(relocation.kind, 8 | 22) {
                let address = (symbol.index as usize)
                    .checked_sub(object.imports.len())
                    .filter(|_| symbol.kind == 0 && !symbol.undefined())
                    .and_then(|ci| code.get((target.0, ci)))
                    .and_then(|location| location.address(relocation.addend).ok());
                key.optional(address);
            }
            if relocation.kind == 9 {
                let index = source.index as usize;
                key.optional(self.custom_offsets.get(&(oi, index)).map(|&v| u64::from(v)));
                key.optional(
                    u64::try_from(relocation.addend)
                        .ok()
                        .and_then(|offset| self.custom_strings.address((oi, index), offset)),
                );
            }
        }
        key.finish()
    }
}
