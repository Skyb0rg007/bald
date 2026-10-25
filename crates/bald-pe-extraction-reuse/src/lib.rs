//! Persist ordered PE archive selection, materializing current selected bytes.
use bald_coff_archive::{Member, ShortImport};
use bald_input_cache_state::{CacheRead, args_identity};
use bald_pe_driver_lto::lto::Lto;
use bald_pe_extract_types::{ExtractionCache, ParsedCoff};
use bald_relink_reuse::{Key, Session};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
mod proof;
type Location = (usize, u64);
type Selected<'a> = (Vec<ParsedCoff<'a>>, Vec<ShortImport>);
#[derive(Serialize, Deserialize)]
struct Record {
    objects: Vec<Location>,
    imports: Vec<Location>,
}
pub struct Plan {
    session: Arc<Session>,
    key: [u8; 16],
    locations: Vec<Vec<u64>>,
}
fn member<'s, 'a>(cache: &'s ExtractionCache<'a>, loc: Location) -> Option<&'s Member<'a>> {
    let members = &cache.archives.get(&loc.0)?.members;
    let index = members.binary_search_by_key(&loc.1, |(at, _)| *at).ok()?;
    Some(&members[index].1)
}
fn thin_path(paths: &[PathBuf], loc: Location, name: &Path) -> Option<PathBuf> {
    Some(
        paths
            .get(loc.0)?
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(name),
    )
}
impl Plan {
    fn encode(&self, (input, offset): Location) -> Option<Location> {
        if offset == u64::MAX {
            return Some((input, offset));
        }
        Some((
            input,
            self.locations.get(input)?.binary_search(&offset).ok()? as u64,
        ))
    }
    fn decode(&self, (input, ordinal): Location) -> Option<Location> {
        if ordinal == u64::MAX {
            return Some((input, ordinal));
        }
        Some((
            input,
            *self
                .locations
                .get(input)?
                .get(usize::try_from(ordinal).ok()?)?,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "selection proves the complete current archive graph"
    )]
    pub fn open(
        cache: CacheRead<'_>,
        paths: &[PathBuf],
        datas: &[&[u8]],
        eager: &[ParsedCoff<'_>],
        policy: &[u8],
        lazy: &[bool],
        inputs: &ExtractionCache<'_>,
        lto: &mut Lto<'_, '_>,
    ) -> Option<Self> {
        let session = Session::open_derived(cache, "pe-archives")?;
        let mut key = Key::default();
        key.bytes(b"pe-archive-selection-v2");
        key.word(args_identity(cache)?.args_hash());
        key.bytes(policy);
        key.word(paths.len() as u64);
        let locations: Vec<Vec<u64>> = (0..paths.len())
            .map(|i| {
                inputs
                    .archives
                    .get(&i)
                    .map_or_else(Vec::new, |a| a.members.iter().map(|m| m.0).collect())
            })
            .collect();
        proof::inputs(&mut key, paths, datas, eager, lazy, inputs, lto, &locations)?;
        Some(Self {
            session,
            key: key.finish(),
            locations,
        })
    }
    pub fn load<'a>(
        &self,
        paths: &[PathBuf],
        cache: &mut ExtractionCache<'a>,
        lto: &mut Lto<'_, 'a>,
    ) -> Option<Selected<'a>> {
        let bytes = self.session.probe_plan("archive-closure", self.key)?;
        let mut record: Record = serde_json::from_slice(&bytes).ok()?;
        for location in record.objects.iter_mut().chain(&mut record.imports) {
            *location = self.decode(*location)?;
        }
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
                            format!(
                                "{}({})",
                                paths.get(loc.0)?.display(),
                                bald_coff_archive::path_identity(&path)
                            ),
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
        _paths: &[PathBuf],
        cache: &ExtractionCache<'_>,
        _lto: &mut Lto<'_, '_>,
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
        let Some(objects) = objects
            .into_iter()
            .map(|loc| self.encode(loc))
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        let Some(imports) = selected
            .1
            .iter()
            .map(|i| self.encode(i.member))
            .collect::<Option<Vec<_>>>()
        else {
            return;
        };
        let record = Record { objects, imports };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            self.session.record(self.key, &bytes);
            self.session.save();
        }
    }
}
