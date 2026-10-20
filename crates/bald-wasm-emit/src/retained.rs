use crate::emit::Final;
use anyhow::Result;
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{blob, name, uint};
use bald_wasm_values::values::SymbolValues;
use hashbrown::HashMap;
use std::cell::OnceCell;
use std::collections::BTreeMap;

pub(crate) struct Retained<'a> {
    pub symbols: Vec<Ref>,
    live: &'a SymbolValues,
    extra: HashMap<Ref, u64>,
}
impl Retained<'_> {
    pub fn get(&self, r: &Ref) -> Option<&u64> {
        self.live.get(r).or_else(|| self.extra.get(r))
    }
}

impl Final<'_, '_> {
    /// Retention follows live chunks, including aliases never visited by GC.
    /// Keep these extra values local to --emit-relocs emission.
    pub(crate) fn retained_values(&self) -> Retained<'_> {
        let mut retained = Retained {
            symbols: self
                .symbols
                .iter()
                .copied()
                .filter(|r| self.values.get(r).is_some())
                .collect(),
            live: self.values,
            extra: HashMap::new(),
        };
        // Most symbols already have dense layout values. Build the reverse
        // chunk map only if an unvisited alias needs it.
        let chunks = OnceCell::new();
        let chunk_values = || {
            self.functions
                .iter()
                .enumerate()
                .map(|(i, &(oi, ci))| {
                    (
                        (oi, 0, self.objects[oi].imports.len() + ci),
                        (self.imported[0] + i) as u64,
                    )
                })
                .chain(self.globals.iter().enumerate().map(|(i, &(oi, gi))| {
                    (
                        (oi, 2, self.objects[oi].globals.len() + gi),
                        (self.imported[2] + self.synthetic_globals + i) as u64,
                    )
                }))
                .chain(self.tags.iter().enumerate().map(|(i, &(oi, ti))| {
                    (
                        (oi, 4, self.objects[oi].tag_imports.len() + ti),
                        (self.imported[4] + i) as u64,
                    )
                }))
                .collect::<HashMap<_, _>>()
        };
        for (oi, object) in self
            .objects
            .iter()
            .enumerate()
            .filter(|(oi, _)| self.active[*oi])
        {
            for (si, s) in object.symbols.iter().enumerate() {
                let r = (oi, si);
                if self.values.get(&r).is_some()
                    || object.discarded(s)
                    || (!s.local() && (self.resolve)(r) != r)
                {
                    continue;
                }
                let value = if s.undefined() {
                    (s.kind == 2)
                        .then(|| self.synthetic_global_indices.get(s.name).copied())
                        .flatten()
                } else if s.kind == 1 && !s.common() && !s.absolute() {
                    self.strings
                        .address((oi, s.index as usize), s.offset)
                        .or_else(|| {
                            self.data_addrs[oi][s.index as usize]
                                .and_then(|v| v.checked_add(s.offset))
                        })
                } else if matches!(s.kind, 0 | 2 | 4) {
                    chunks
                        .get_or_init(chunk_values)
                        .get(&(oi, s.kind, s.index as usize))
                        .copied()
                } else {
                    None
                };
                if let Some(value) = value {
                    retained.extra.insert(r, value);
                    retained.symbols.push(r);
                }
            }
        }
        if !retained.extra.is_empty() {
            retained.symbols.sort_unstable();
        }
        retained
    }

    pub(crate) fn append_comdats(
        &self,
        linking: &mut Vec<u8>,
        data_location: &impl Fn(u64) -> Option<(u32, u64)>,
    ) -> Result<()> {
        let mut groups: BTreeMap<&str, Vec<(u8, u32)>> = BTreeMap::new();
        let mut code = HashMap::new();
        let mut data = HashMap::new();
        for (oi, object) in self
            .objects
            .iter()
            .enumerate()
            .filter(|(oi, _)| self.active[*oi])
        {
            for group in &object.comdats {
                for &(kind, index) in &group.entries {
                    match kind {
                        0 => {
                            data.insert((oi, index as usize), group.name);
                        }
                        1 => {
                            code.insert((oi, index as usize), group.name);
                        }
                        _ => {}
                    }
                }
            }
        }
        if code.is_empty() && data.is_empty() {
            return Ok(());
        }
        for (index, &(oi, ci)) in self.functions.iter().enumerate() {
            if let Some(&group) = code.get(&(oi, self.objects[oi].imports.len() + ci)) {
                groups
                    .entry(group)
                    .or_default()
                    .push((1, (self.imported[0] + index).try_into()?));
            }
        }
        let mut first = BTreeMap::new();
        for (index, &r) in self.passive_data.iter().enumerate() {
            first.insert(index as u32, r);
        }
        for &r in self.data {
            if let Some((index, _)) = self.data_addrs[r.0][r.1].and_then(data_location) {
                first.entry(index).or_insert(r);
            }
        }
        for (index, r) in first {
            if let Some(&group) = data.get(&r) {
                groups.entry(group).or_default().push((0, index));
            }
        }
        if !groups.is_empty() {
            let mut bytes = Vec::new();
            uint(&mut bytes, groups.len().try_into()?);
            for (group, entries) in groups {
                name(&mut bytes, group);
                uint(&mut bytes, 0);
                uint(&mut bytes, entries.len().try_into()?);
                for (kind, index) in entries {
                    bytes.push(kind);
                    uint(&mut bytes, index);
                }
            }
            linking.push(7);
            blob(linking, &bytes);
        }
        Ok(())
    }
}
