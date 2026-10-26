//! Retain archive closure and its ordered extraction report by symbol facts.
use bald_input_cache_state::{CacheRead, args_identity};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, LazySym};
use bald_relink_reuse::{Key, Session};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[derive(Serialize, Deserialize)]
struct Record {
    live: Vec<bool>,
    order: Vec<usize>,
    why: Vec<(u32, Option<u32>, Vec<u8>)>,
}
pub struct Selection<'link> {
    pub live: Vec<bool>,
    pub order: Vec<usize>,
    pub why: Vec<WhyExtract<'link>>,
}
pub struct Plan {
    session: Arc<Session>,
    key: [u8; 16],
}
impl Plan {
    pub fn open<'link>(
        cache: CacheRead<'_>,
        units: &[impl ExtractionInput<'link>],
        policy: &[u8],
    ) -> Option<Self> {
        if units.iter().all(|unit| {
            unit.archive_name_len() == 0
                && matches!(unit.extraction_view(), ExtractionView::Object(_))
        }) {
            return None;
        }
        let session = Session::open_derived(cache, "elf-archives")?;
        let mut key = Key::default();
        key.bytes(b"elf-archive-closure-v5");
        key.word(args_identity(cache)?.args_hash());
        key.bytes(policy);
        // Root expressions, option files and shared libraries are inputs too.
        let mut recorded = cache.recorded_inputs();
        recorded.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.data.cmp(b.data)));
        for input in recorded {
            if !input.data.starts_with(b"\x7fELF")
                && !input.data.starts_with(b"!<arch>\n")
                && !input.data.starts_with(b"!<thin>\n")
            {
                key.bytes(input.path.as_bytes());
                key.bytes(input.data);
            }
        }
        key.word(units.len() as u64);
        for unit in units {
            key.word(unit.rank() as u64);
            key.word(unit.read_until() as u64);
            key.word(unit.archive_name_len() as u64);
            match unit.extraction_view() {
                ExtractionView::Object(obj) => {
                    key.word(0);
                    key.bytes(obj.name.as_bytes());
                    let symbols = obj.symbols.get(obj.first_global..)?;
                    key.word(symbols.len() as u64);
                    let metadata = obj.gsym_meta_all();
                    key.word(metadata.len() as u64);
                    // Reuse the compact symbol facts, without hashing each
                    // short name separately or retaining irrelevant geometry.
                    for (index, symbol) in symbols.iter().enumerate() {
                        key.compact_bytes(obj.sym_name(symbol));
                        key.word(
                            u64::from(symbol.st_info)
                                | (u64::from(symbol.st_other) << 8)
                                | (u64::from(symbol.is_undef()) << 16)
                                | (u64::from(symbol.is_common()) << 17)
                                | (u64::from(metadata.get(index).map_or(0, |m| m.flags)) << 32),
                        );
                    }
                    for extra in metadata.iter().skip(symbols.len()) {
                        key.word(u64::from(extra.flags));
                    }
                }
                ExtractionView::Summary {
                    name,
                    syms,
                    meta,
                    lazy,
                    ..
                } => {
                    key.word(1);
                    key.bytes(name.as_bytes());
                    key.word(u64::from(lazy));
                    key.word(syms.len() as u64);
                    for (symbol, metadata) in syms.iter().zip(meta) {
                        let (tag, name) = match *symbol {
                            LazySym::StrongUndef(n) => (0, n),
                            LazySym::WeakUndef(n) => (1, n),
                            LazySym::Def(n) => (2, n),
                            LazySym::StrongDef(n) => (3, n),
                            LazySym::Common(n) => (4, n),
                        };
                        key.word(tag);
                        key.bytes(name);
                        key.word(metadata.flags as u64);
                    }
                    if syms.len() != meta.len() {
                        return None;
                    }
                }
                ExtractionView::Dso(dso) => {
                    key.word(2);
                    key.bytes(dso.name.as_bytes());
                    key.bytes(dso.soname.as_slice());
                    key.word(u64::from(dso.as_needed));
                    key.word(u64::from(dso.copy_needed));
                    let mut defs: Vec<_> = dso.defs.iter().collect();
                    defs.sort_by_key(|(name, _)| *name);
                    key.word(defs.len() as u64);
                    for (name, symbol) in defs {
                        key.bytes(name);
                        key.word(u64::from(symbol.weak));
                        key.word(symbol.sym_type as u64);
                        key.word(u64::from(symbol.protected));
                        key.bytes(symbol.version.unwrap_or_default());
                    }
                    key.word(dso.refs.len() as u64);
                    for reference in &dso.refs {
                        key.bytes(reference.name);
                        key.word(reference.kind as u64);
                        key.word(reference.sym_type as u64);
                        key.word(u64::from(reference.versioned));
                    }
                    key.word(dso.needed.len() as u64);
                    for name in &dso.needed {
                        key.bytes(name);
                    }
                }
            }
        }
        Some(Self {
            session,
            key: key.finish(),
        })
    }
    pub fn load<'link>(
        &self,
        storage: &'link LinkStorage,
        count: usize,
    ) -> Option<Selection<'link>> {
        let bytes = self.session.probe_plan("archive-closure", self.key)?;
        let record: Record = serde_json::from_slice(&bytes).ok()?;
        if record.live.len() != count
            || record
                .order
                .iter()
                .any(|&id| id >= count || !record.live[id])
            || record.why.iter().any(|(member, referrer, _)| {
                *member as usize >= count || referrer.is_some_and(|id| id as usize >= count)
            })
        {
            return None;
        }
        let why = storage.with_arena(|arena| {
            record
                .why
                .into_iter()
                .map(|(member, referrer, symbol)| WhyExtract {
                    member: FileId::from_u32(member),
                    referrer: referrer.map_or(WhyReferrer::CommandLine, |id| {
                        WhyReferrer::File(FileId::from_u32(id))
                    }),
                    symbol: arena.copy_slice(&symbol),
                })
                .collect()
        });
        self.session.accept_plan("archive-closure", self.key, bytes);
        Some(Selection {
            live: record.live,
            order: record.order,
            why,
        })
    }
    pub fn finish(&self, live: &[bool], order: &[usize], why: &[WhyExtract<'_>], stats: bool) {
        let record = Record {
            live: live.to_vec(),
            order: order.to_vec(),
            why: why
                .iter()
                .map(|why| {
                    (
                        why.member.get(),
                        match why.referrer {
                            WhyReferrer::CommandLine => None,
                            WhyReferrer::File(file) => Some(file.get()),
                        },
                        why.symbol.to_vec(),
                    )
                })
                .collect(),
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            self.session.record(self.key, &bytes);
        }
        self.session.save();
        if stats {
            self.session.report_phase("archive-closure");
        }
    }
}
