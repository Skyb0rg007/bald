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
        // Reserve the common header and binding facts without small-buffer
        // growth, preserving the established allocation policy.
        let mut key = Key::with_capacity(192);
        key.bytes(b"wasm-relocation-transform-v9");
        key.bytes(input);
        key.optional(tombstone);
        key.word(chunk.relocs.len() as u64);
        let mut environment = 0;
        for relocation in self.objects[oi].relocs(chunk) {
            key.word(u64::from(relocation.kind));
            key.word(relocation.offset as u64);
            key.word(relocation.addend as u64);
            if tombstone.is_none()
                && matches!(relocation.kind, 2 | 5 | 16 | 19)
                && first(&mut environment, 1)
            {
                key.word(u64::from(self.opts.pic()));
                key.word(u64::from(self.opts.import_dynamic));
                key.word(u64::from(data.is_some()));
                key.word(u64::from(chunk.tls));
            }
            if matches!(relocation.kind, 3..=5 | 11 | 14..=17 | 21 | 23 | 25 | 27)
                && first(&mut environment, 2)
            {
                key.word(self.address_limit);
            }
            if matches!(relocation.kind, 23 | 27) && first(&mut environment, 4) {
                key.optional(data.and_then(|di| self.data_addrs[oi][di]));
            }
            if (tombstone.is_none() && matches!(relocation.kind, 21 | 25)
                || tombstone.is_some() && matches!(relocation.kind, 5 | 16))
                && first(&mut environment, 8)
            {
                key.word(u64::from(self.opts.multithreaded()));
                key.word(u64::from(self.tls_debug));
            }
            if (matches!(relocation.kind, 21 | 25)
                || tombstone.is_some() && self.tls_debug && matches!(relocation.kind, 5 | 16))
                && first(&mut environment, 16)
            {
                key.word(self.tls_base);
            }
            if matches!(relocation.kind, 12 | 24) && first(&mut environment, 32) {
                key.word(self.opts.table_base);
            }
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
            // Binding strength, visibility and symbol-table positions do not
            // transform the field. Current resolution/maps above supply their
            // result; only these symbol properties branch inside the applier.
            key.word(
                u64::from(symbol.flags & (0x10 | 0x100 | 0x200))
                    | (u64::from(symbol.common()) << 32),
            );
            // Input data offsets are coordinates, not independent operands.
            // Ordinary fields use the resolved value; merged strings below
            // prove the lookup at offset + addend by its current result.
            let value = self
                .values
                .get(&target)
                .copied()
                .or_else(|| tombstone.and_then(|_| self.emitted_value(target)));
            key.optional(value);
            if relocation.kind == 0 {
                key.optional(self.call_imports.get(&target).map(|&v| u64::from(v)));
            }
            key.optional(self.got.get(&target).map(|&v| u64::from(v)));
            key.optional(self.dynamic_got.get(&target).map(|&v| u64::from(v)));
            key.optional(self.synthetic_global_indices.get(symbol.name).copied());
            if let Some(value) = value {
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
                    .and_then(|location| location.relocation_address(relocation.addend).ok());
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

// Shared environment facts are emitted at their first dependent relocation.
// Dense data chunks must not hash the same options thousands of times.
#[inline]
fn first(seen: &mut u8, bit: u8) -> bool {
    if *seen & bit != 0 {
        false
    } else {
        *seen |= bit;
        true
    }
}
