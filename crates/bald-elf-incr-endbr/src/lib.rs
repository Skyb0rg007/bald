//! Source-keyed pre-transformation landing-pad facts for localized ELF edits.
pub mod codec;
mod geometry;
mod source;
use bald_code_rewrite::{Kind, LandingPads};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::{FieldWrite, PatchMode};
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_relink_reuse::{Key, Session};
use codec::{Head, Member};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Default)]
struct RecordedGroup {
    members: Vec<Member>,
    records: Vec<Option<bald_input_types::CacheRecordId>>,
}
pub struct Source<'a> {
    pub path: String,
    pub member: String,
    pub data: &'a [u8],
    pub record: Option<bald_input_types::CacheRecordId>,
    pub heads: Vec<Head>,
}
fn key(generation: [u8; 16], placement: [u8; 16], hash: u64) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"elf-endbr-target-proof-v4");
    key.bytes(&generation);
    key.bytes(&placement);
    key.word(hash);
    key.finish()
}

/// Record full-layout facts before the image's landing pads are rewritten.
pub fn record(cache: CacheRecorder<'_>, sources: Vec<Source<'_>>, session: Option<&Session>) {
    let Some(session) = session else {
        return;
    };
    let generation = cache.next_generation();
    cache.read().with_recorded_inputs(|notes| {
        let by_path: FxHashMap<_, _> = notes
            .iter()
            .map(|note| (note.path.as_str(), note))
            .collect();
        let mut by_data = None;
        let mut groups: BTreeMap<&str, RecordedGroup> = BTreeMap::new();
        for mut source in sources {
            let data = source.data;
            source.heads.sort_unstable_by(|a, b| {
                a.offset
                    .cmp(&b.offset)
                    .then_with(|| b.rewritten.cmp(&a.rewritten))
                    .then_with(|| {
                        let a = source::full_head(data, a.section, a.value).unwrap_or(false);
                        let b = source::full_head(data, b.section, b.value).unwrap_or(false);
                        b.cmp(&a)
                    })
            });
            source.heads.dedup_by_key(|head| head.offset);
            let note = by_path
                .get(source.path.as_str())
                .copied()
                .filter(|note| !note.data.starts_with(b"!<thin>\n"))
                .or_else(|| {
                    let by_data = by_data.get_or_insert_with(|| {
                        notes
                            .iter()
                            .map(|note| ((note.data.as_ptr() as usize, note.data.len()), note))
                            .collect::<FxHashMap<_, _>>()
                    });
                    by_data
                        .get(&(source.data.as_ptr() as usize, source.data.len()))
                        .copied()
                });
            let Some(note) = note else { continue };
            let member = if note.path == source.path {
                source.member
            } else {
                String::new()
            };
            let group = groups.entry(note.path.as_str()).or_default();
            group.members.push(Member {
                name: member,
                heads: source.heads,
            });
            group.records.push(source.record);
        }
        for (path, RecordedGroup { members, records }) in groups {
            let Some(note) = by_path.get(path) else {
                continue;
            };
            let hash = note
                .content_hash
                .unwrap_or_else(|| bald_input_fingerprint::probe_hash(note.data));
            if let Some(placement) = geometry::recorded(cache, &records, &members) {
                session.record(key(generation, placement, hash), &codec::encode(&members));
            }
        }
    });
}

struct Observation {
    rewrite: Arc<LandingPads>,
    targets: Vec<(usize, usize)>,
}
struct Update {
    key: [u8; 16],
    members: Vec<Member>,
    observation: Option<Observation>,
}
pub struct Pending {
    session: Arc<Session>,
    updates: Vec<Update>,
}
impl Pending {
    pub fn checked_heads(&self) -> usize {
        self.updates
            .iter()
            .filter_map(|update| update.observation.as_ref())
            .map(|observation| observation.targets.len())
            .sum()
    }

    /// A new source hash is published only after the corresponding output edit.
    /// Missing publication makes the next patch decline, rather than use old facts.
    pub fn save(self) -> Option<()> {
        for mut update in self.updates {
            if let Some(Observation { rewrite, targets }) = update.observation {
                let observed = rewrite.observed.get()?;
                if observed.len() != targets.len() || rewrite.sites.len() != targets.len() {
                    return None;
                }
                for ((&(member, head), raw), &(_, enabled)) in
                    targets.iter().zip(observed).zip(&rewrite.sites)
                {
                    update
                        .members
                        .get_mut(member)?
                        .heads
                        .get_mut(head)?
                        .rewritten = enabled && *raw == rewrite.kind.pad();
                }
            }
            self.session
                .record(update.key, &codec::encode(&update.members));
        }
        self.session.save();
        Some(())
    }
}

pub fn prepare(cache: CacheRead<'_>, plan: &mut FastPatchPlan) -> Option<Pending> {
    let loaded = cache.loaded()?;
    let generation = loaded.generation;
    if generation == [0; 16] {
        return None;
    }
    let session = Session::open_proven(cache, "elf")?;
    let file = bald_input_cache_io::open_regular(cache.output_path()?, false).ok()?;
    // SAFETY: generic proof established this output; the view remains read-only.
    let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let kind = match image.get(18..20)? {
        [62, 0] => Kind::X64,
        [183, 0] | [0, 183] => Kind::Arm64,
        _ => return None,
    };
    let (pad, nop) = (kind.pad(), kind.nop());
    let mut updates = Vec::new();
    for file in &plan.output.files {
        let at = file.note_chash_off.checked_sub(loaded.notes_off)?;
        let hash = u64::from_le_bytes(loaded.notes.get(at..at.checked_add(8)?)?.try_into().ok()?);
        let old_path = plan
            .cache
            .rename
            .as_ref()
            .and_then(|rename| {
                rename
                    .renamed
                    .iter()
                    .find(|(_, new)| new == &file.path)
                    .map(|(old, _)| old.as_str())
            })
            .unwrap_or(&file.path);
        let placement = geometry::current(cache, old_path, file)?;
        let bytes = session.retained(key(generation, placement.key, hash))?;
        let mut members = codec::decode(&bytes)?;
        let mut ranges: Vec<_> = file
            .secs
            .iter()
            .filter_map(|section| {
                let start = section.out_off?;
                let len = match section.mode {
                    PatchMode::Window { zero_to, .. } | PatchMode::Gaps { zero_to, .. } => {
                        section.size.max(zero_to)
                    }
                    PatchMode::Resize { slot, .. } => slot,
                    PatchMode::FieldWrites { .. } => return None,
                };
                Some((start, start.checked_add(len)?))
            })
            .collect();
        ranges.sort_unstable();
        let mut end = 0;
        for range in &mut ranges {
            end = end.max(range.1);
            range.1 = end;
        }
        let touched = |offset: u64| {
            let last = ranges.partition_point(|range| range.0 < offset.saturating_add(4));
            last != 0 && ranges[last - 1].1 > offset
        };
        let archived = members.iter().any(|member| {
            !member.name.is_empty() && member.heads.iter().any(|head| touched(head.offset))
        });
        let archive = if archived {
            Some(source::members(
                file.data.get(..usize::try_from(file.input_size).ok()?)?,
            )?)
        } else {
            None
        };
        let mut sites = Vec::new();
        let mut targets = Vec::new();
        for (mi, member) in members.iter_mut().enumerate() {
            if !member.heads.iter().any(|head| touched(head.offset)) {
                continue;
            }
            let data = if member.name.is_empty() {
                &file.data[..]
            } else {
                *archive.as_ref()?.get(member.name.as_str())?
            };
            for (hi, head) in member.heads.iter_mut().enumerate() {
                if !touched(head.offset) {
                    continue;
                }
                let &(base, _) = placement
                    .members
                    .get(member.name.as_str())?
                    .get(&bald_input_types::SectionId::from_u32(head.section))?;
                if base.checked_add(head.value)? != head.offset {
                    return None;
                }
                if head.rewritten {
                    let at = usize::try_from(head.offset).ok()?;
                    if image.get(at..at.checked_add(4)?)? != nop {
                        return None;
                    }
                    plan.output.originals.push(FieldWrite {
                        output_offset: head.offset,
                        value: u64::from(u32::from_le_bytes(pad)),
                        width: 4,
                    });
                }
                sites.push((
                    head.offset,
                    source::full_head(data, head.section, head.value)?,
                ));
                targets.push((mi, hi));
            }
        }
        let observation = if sites.is_empty() {
            None
        } else {
            let rewrite = Arc::new(LandingPads {
                sites,
                kind,
                observed: std::sync::OnceLock::new(),
            });
            plan.output.code_rewrites.push(rewrite.clone());
            Some(Observation { rewrite, targets })
        };
        updates.push(Update {
            key: key(generation, placement.key, file.new_chash),
            members,
            observation,
        });
    }
    Some(Pending { session, updates })
}
