//! GNU start-stop GC ignores the first live relocation to each marker.
//! Recover multiplicity only when a section whose prepared edges mention
//! these rare synthesized symbols becomes live.
use crate::StartStop;
use bald_gc_pre::GcPre;
use bald_input_types::{FileRef, GlobalId, InputSectionId};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

/// How many live references a marker has seen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Unseen,
    /// The first, which GNU ld ignores.
    Ignored,
    /// A second: the marker's owner is retained.
    Retained,
}

/// Cold marker state; ordinary GC records retain their compact representation.
pub struct References<'a, 'link> {
    pending: Vec<InputSectionId>,
    markers: FxHashMap<GlobalId, (Option<InputSectionId>, Seen)>,
    retained: Vec<InputSectionId>,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
}

impl<'a, 'link> References<'a, 'link> {
    #[cold]
    pub fn new(
        markers: &StartStop<'_>,
        files: &'a [FileRef<'link>],
        resolution: &'a Resolution<'link>,
        pre: &GcPre,
    ) -> Self {
        let mut sources = markers.referrers(files, resolution, pre);
        sources.sort_unstable();
        sources.dedup_by_key(|(source, _)| *source);
        Self {
            pending: sources.into_iter().map(|(source, _)| source).collect(),
            markers: markers
                .markers
                .iter()
                .map(|&(global, name)| (global, (markers.targets[name as usize].first().copied(), Seen::Unseen)))
                .collect(),
            retained: Vec::new(),
            files,
            resolution,
        }
    }

    /// Decode each source once, when it becomes live. The caller drains any
    /// newly retained owners before calling again, closing marker/GC cycles.
    #[cold]
    pub fn activate(
        &mut self,
        live: impl Fn(InputSectionId) -> bool,
        mut mark: impl FnMut(InputSectionId) -> bool,
    ) -> Vec<InputSectionId> {
        let Self { pending, markers, retained, files, resolution } = self;
        let mut newly_live = Vec::new();
        pending.retain(|&source| {
            if !live(source) {
                return true;
            }
            let object = &files[source.file().index()];
            let Ok(relocations) = object.relas_for(source.section().index()) else {
                return false;
            };
            let globals = &resolution.file_globals[source.file().index()];
            for relocation in relocations {
                let Some(global) =
                    (relocation.sym() as usize).checked_sub(object.first_global).and_then(|index| globals.get(index))
                else {
                    continue;
                };
                let Some((owner, seen)) = markers.get_mut(global) else {
                    continue;
                };
                match *seen {
                    Seen::Unseen => *seen = Seen::Ignored,
                    Seen::Ignored => {
                        *seen = Seen::Retained;
                        if let Some(owner) = *owner {
                            retained.push(owner);
                            if mark(owner) {
                                newly_live.push(owner);
                            }
                        }
                    }
                    Seen::Retained => {}
                }
            }
            false
        });
        newly_live
    }

    pub fn retained(&self) -> &[InputSectionId] {
        &self.retained
    }
}
