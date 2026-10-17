//! Persist ordered PE archive selection, materializing current selected bytes.
use bald_coff_archive::{Member, ShortImport};
use bald_input_cache_state::{CacheRead, args_identity};
use bald_pe_driver_lto::lto::Lto;
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use bald_relink_reuse::{Key, Session};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
type Location = (usize, u64);
type Selected<'a> = (Vec<ParsedCoff<'a>>, Vec<ShortImport>);
#[derive(Serialize, Deserialize)]
struct Record {
    objects: Vec<Location>,
    imports: Vec<Location>,
    thin: Vec<(Location, [u8; 16])>,
}
pub struct Plan {
    session: Arc<Session>,
    key: [u8; 16],
}
fn member<'s, 'a>(cache: &'s ExtractionCache<'a>, loc: Location) -> Option<&'s Member<'a>> {
    let members = &cache.archives.get(&loc.0)?.members;
    let index = members.binary_search_by_key(&loc.1, |(at, _)| *at).ok()?;
    Some(&members[index].1)
}
fn thin_path(paths: &[PathBuf], loc: Location, name: &str) -> Option<PathBuf> {
    Some(
        paths
            .get(loc.0)?
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(name),
    )
}
fn digest(bytes: &[u8]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(bytes);
    key.finish()
}
impl Plan {
    pub fn open(
        cache: CacheRead<'_>,
        paths: &[PathBuf],
        datas: &[&[u8]],
        eager: &[ParsedCoff<'_>],
        policy: &[u8],
        lazy: &[bool],
    ) -> Option<Self> {
        let session = Session::open_derived(cache, "pe-archives")?;
        let mut key = Key::default();
        key.bytes(b"pe-archive-selection-v1");
        key.word(args_identity(cache)?.args_hash());
        key.bytes(policy);
        key.word(paths.len() as u64);
        for (index, (path, data)) in paths.iter().zip(datas).enumerate() {
            key.bytes(path.as_os_str().as_encoded_bytes());
            // Loose-object code bodies do not determine extraction. Archive
            // indexes and nonnative payloads retain their complete proof.
            if !bald_coff::is_coff(data) || lazy.get(index).copied().unwrap_or(false) {
                key.bytes(data);
            }
        }
        key.word(eager.len() as u64);
        for object in eager {
            key.bytes(object.name.as_bytes());
            key.word(object.header.machine as u64);
            key.word(object.symbols.len() as u64);
            for (index, symbol) in object.symbols.iter().enumerate() {
                key.bytes(object.symbol_name(symbol));
                for n in [
                    symbol.value as u64,
                    symbol.section_number as u64,
                    symbol.sym_type as u64,
                    symbol.storage_class as u64,
                ] {
                    key.word(n);
                }
                key.optional(
                    object
                        .weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))
                        .map(|s| s.index() as u64),
                );
            }
            for (directive, argument) in object.directives() {
                key.bytes(directive);
                key.word(u64::from(argument.is_some()));
                if let Some(argument) = argument {
                    key.bytes(argument);
                }
            }
        }
        Some(Self {
            session,
            key: key.finish(),
        })
    }
    pub fn load<'a>(
        &self,
        paths: &[PathBuf],
        cache: &mut ExtractionCache<'a>,
        lto: &mut Lto<'_, 'a>,
    ) -> Option<Selected<'a>> {
        let bytes = self.session.probe_plan("archive-closure", self.key)?;
        let record: Record = serde_json::from_slice(&bytes).ok()?;
        // Validate all locations and external thin inputs before LTO parsing
        // can add a selected module to its current invocation.
        for &loc in &record.objects {
            if !cache.objects.contains_key(&loc)
                && !matches!(member(cache, loc)?, Member::Coff(_) | Member::Thin(_))
            {
                return None;
            }
        }
        for &loc in &record.imports {
            if !matches!(member(cache, loc)?, Member::Import(_)) {
                return None;
            }
        }
        for &(loc, expected) in &record.thin {
            let Member::Thin(name) = member(cache, loc)? else {
                return None;
            };
            if digest(lto.load_thin(&thin_path(paths, loc, name)?).ok()?) != expected {
                return None;
            }
        }
        let mut objects = Vec::with_capacity(record.objects.len());
        for loc in record.objects {
            let object = if let Some(object) = cache.objects.get(&loc) {
                object.clone()
            } else {
                let (data, name) = match member(cache, loc)? {
                    Member::Coff(bytes) => (
                        *bytes,
                        cache
                            .archives
                            .get(&loc.0)?
                            .object_name(paths.get(loc.0)?, loc.1),
                    ),
                    Member::Thin(name) => {
                        let path = thin_path(paths, loc, name)?;
                        let data = lto.load_thin(&path).ok()?;
                        (
                            data,
                            format!("{}({})", paths.get(loc.0)?.display(), path.display()),
                        )
                    }
                    _ => return None,
                };
                let object = lto.parse(name, data).ok()?;
                cache.objects.insert(loc, object.clone());
                object
            };
            objects.push(object);
        }
        let imports = record
            .imports
            .into_iter()
            .map(|loc| {
                let Member::Import(bytes) = member(cache, loc)? else {
                    return None;
                };
                let mut import = bald_coff_archive::parse_short_import(bytes).ok()?;
                import.library = paths.get(loc.0)?.display().to_string();
                import.member = loc;
                Some(import)
            })
            .collect::<Option<Vec<_>>>()?;
        // A default-library extension must revisit the current graph. The
        // old invocation's interner IDs are deliberately not replayed.
        cache.pending_export_mangles = true;
        self.session.accept_plan("archive-closure", self.key, bytes);
        self.session.save();
        Some((objects, imports))
    }
    pub fn record(
        &self,
        paths: &[PathBuf],
        cache: &ExtractionCache<'_>,
        lto: &mut Lto<'_, '_>,
        selected: (&[ParsedCoff<'_>], &[ShortImport]),
    ) {
        let mut locations: Vec<_> = cache
            .objects
            .iter()
            .map(|(&loc, object)| (Arc::as_ptr(object) as usize, loc))
            .collect();
        locations.sort_unstable();
        let objects = selected
            .0
            .iter()
            .map(|object| {
                let ptr = Arc::as_ptr(object) as usize;
                locations
                    .binary_search_by_key(&ptr, |(ptr, _)| *ptr)
                    .ok()
                    .map(|index| locations[index].1)
            })
            .collect::<Option<Vec<_>>>();
        let Some(objects) = objects else {
            return;
        };
        let mut thin = Vec::new();
        for &loc in &objects {
            if let Some(Member::Thin(name)) = member(cache, loc) {
                let Some(path) = thin_path(paths, loc, name) else {
                    return;
                };
                let Ok(bytes) = lto.load_thin(&path) else {
                    return;
                };
                thin.push((loc, digest(bytes)));
            }
        }
        let record = Record {
            objects,
            imports: selected.1.iter().map(|import| import.member).collect(),
            thin,
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            self.session.record(self.key, &bytes);
            self.session.save();
        }
    }
}
