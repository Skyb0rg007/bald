use bald_cache_codec::{Cursor, write_usize};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_state::state::name_key;
use bald_pe_incr_weak_frontier::source::{Candidate, Source};
use bald_relink_reuse::Key;
use std::collections::BTreeMap;
#[derive(Clone, Copy)]
pub(super) struct Declaration {
    pub key: u128,
    pub candidate: Candidate,
}
pub(super) struct Owner {
    pub digest: [u8; 16],
    pub fixed: [u8; 16],
    pub masked: u64,
    pub public: Vec<(u128, [u8; 16])>,
    pub rank: u64,
    pub declarations: Vec<Declaration>,
}
impl Owner {
    pub fn sections(&self) -> std::collections::BTreeSet<u128> {
        self.declarations
            .iter()
            .filter_map(|row| match row.candidate.source {
                Source::Section { section, .. } => Some(section),
                Source::Absolute(_) | Source::Undefined => None,
            })
            .collect()
    }
    pub fn parse(object: &CoffObject<'_>, owner: u32, rank: u64) -> Option<Self> {
        let mut fixed = Key::default();
        fixed.bytes(b"pe-fixed-public-weak-owner-v1");
        let keys = std::cell::OnceCell::new();
        let mut declarations = Vec::new();
        let mut public = BTreeMap::<u128, Key>::new();
        for (i, symbol) in object.symbols.iter().enumerate() {
            if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                && (symbol.section_number > 0
                    || symbol.section_number == IMAGE_SYM_ABSOLUTE
                    || symbol.common_size().is_some())
            {
                let row = public
                    .entry(name_key(object.symbol_name(symbol)))
                    .or_default();
                row.word(symbol.section_number.min(1) as u64);
                row.word(if symbol.section_number > 0 {
                    0
                } else {
                    u64::from(symbol.value != 0)
                });
            }
            let Some(alias) = bald_pe_weak::Alias::at(object, owner as usize, i).ok()? else {
                continue;
            };
            // This frontier elects by order and optional-zero strength. It
            // cannot certify anti-dependency precedence; use full selection.
            if alias.search == bald_coff_types::IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
                return None;
            }
            let target = object.symbols.get(alias.target.index())?;
            let source = if target.section_number == IMAGE_SYM_ABSOLUTE {
                Source::Absolute(target.value)
            } else if target.section_number > 0 && target.storage_class != IMAGE_SYM_CLASS_EXTERNAL
            {
                let si = target.section_number as usize - 1;
                if object.sections.get(si)?.characteristics & bald_coff_types::IMAGE_SCN_LNK_COMDAT
                    != 0
                {
                    return None;
                }
                let keys = keys.get_or_init(|| {
                    let roles = vec![None; object.sections.len()];
                    bald_pe_incr_model::keys::section_keys(object, &roles)
                });
                Source::Section {
                    section: name_key(keys.get(si)?),
                    offset: target.value,
                }
            } else {
                return None;
            };
            let candidate = Candidate {
                owner,
                symbol: u32::try_from(i).ok()?,
                target: alias.target.get(),
                fallback: name_key(alias.fallback),
                public: target.storage_class == IMAGE_SYM_CLASS_EXTERNAL,
                source,
            };
            let mut frozen = candidate;
            frozen.symbol = 0;
            frozen.target = 0;
            frozen.source = match source {
                Source::Section { section, .. } => Source::Section { section, offset: 0 },
                Source::Absolute(_) | Source::Undefined => Source::Absolute(if candidate.public {
                    u32::from(target.value != 0)
                } else {
                    0
                }),
            };
            fixed.word(u64::from(symbol.sym_type));
            fixed.word(symbol.section_number as u64);
            fixed.word(u64::from(symbol.value));
            fixed.bytes(alias.name);
            fixed.bytes(alias.fallback);
            fixed.bytes(&frozen.encode());
            fixed.word(u64::from(target.sym_type));
            fixed.word(u64::from(target.storage_class));
            fixed.bytes(object.first_aux_record(i)?.get(4..8)?);
            declarations.push(Declaration {
                key: name_key(alias.name),
                candidate,
            });
        }
        drop(keys);
        Some(Self {
            digest: bald_pe_write_plan::coff_content_digest(object),
            fixed: fixed.finish(),
            masked: bald_pe_incr_refs::policy::weak_fixed_invariants(object),
            public: public
                .into_iter()
                .map(|(key, row)| (key, row.finish()))
                .collect(),
            rank,
            declarations,
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = b"PWEAKO05".to_vec();
        bytes.extend_from_slice(&self.digest);
        bytes.extend_from_slice(&self.fixed);
        bytes.extend_from_slice(&self.rank.to_le_bytes());
        bytes.extend_from_slice(&self.masked.to_le_bytes());
        write_usize(&mut bytes, self.public.len());
        for (key, row) in &self.public {
            bytes.extend_from_slice(&key.to_le_bytes());
            bytes.extend_from_slice(row);
        }
        write_usize(&mut bytes, self.declarations.len());
        for row in &self.declarations {
            bytes.extend_from_slice(&row.key.to_le_bytes());
            bytes.extend_from_slice(&row.candidate.encode());
        }
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(bytes.strip_prefix(b"PWEAKO05")?);
        let digest = c.array::<16>()?;
        let fixed = c.array::<16>()?;
        let rank = c.word()?;
        let masked = c.word()?;
        let public = c.list(32, |c| {
            Some((u128::from_le_bytes(c.array::<16>()?), c.array::<16>()?))
        })?;
        if public.windows(2).any(|p| p[0].0 >= p[1].0) {
            return None;
        }
        let declarations = c.list(74, |c| {
            Some(Declaration {
                key: u128::from_le_bytes(c.array::<16>()?),
                candidate: Candidate::decode(c.take(58)?)?,
            })
        })?;
        if !c.is_done() {
            return None;
        }
        Some(Self {
            digest,
            fixed,
            masked,
            public,
            rank,
            declarations,
        })
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
#[ignore = "manual component benchmark; input supplied by bench-weak-owner.py"]
fn bench_owner_facts() {
    let data = bald_bench_support::component::input();
    let object = CoffObject::parse("component", &data).unwrap();
    bald_bench_support::component::run(|| Owner::parse(&object, 0, 0).unwrap().encode());
}
