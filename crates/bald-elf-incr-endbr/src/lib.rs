//! Source-keyed pre-transformation landing-pad facts for localized ELF edits.
use bald_elf_incr_endbr_codec as codec;
pub mod references;
use bald_elf_incr_geometry as geometry;
mod scalar;
mod source;
mod transitions;
use bald_code_rewrite::{Kind, LandingPads};
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::{FieldWrite, PatchMode};
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_relink_reuse::{Key, Session};
use codec::{Head, Member};
use std::sync::Arc;

pub struct Source<'a> {
    pub path: String,
    pub member: String,
    pub data: &'a [u8],
    pub record: Option<bald_input_types::CacheRecordId>,
    pub heads: Vec<Head>,
    pub references: Vec<codec::Reference>,
    pub bindings: Vec<codec::Binding>,
}
fn key(generation: [u8; 16], placement: [u8; 16], hash: u64) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"elf-endbr-target-proof-v11");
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
    let sources = sources
        .into_iter()
        .map(|mut source| {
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
            let owner = (source.heads.len() > 8)
                .then(|| source.record.and_then(|r| u32::try_from(r.index()).ok()))
                .flatten();
            geometry::groups::Source {
                path: source.path,
                member: source.member,
                data: source.data,
                record: source.record,
                payload: (source.heads, source.references, source.bindings, owner),
            }
        })
        .collect();
    geometry::groups::record(cache, sources, |group| {
        let members: Vec<_> = group
            .members
            .into_iter()
            .map(|(name, (heads, references, bindings, owner))| Member {
                bindings,
                name,
                heads,
                references,
                owner,
            })
            .collect();
        session.record(
            key(generation, group.placement, group.content_hash),
            &codec::encode(&members),
        );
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
    pub fn record(self) -> Option<()> {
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
        Some(())
    }
}

pub fn prepare(
    cache: CacheRead<'_>,
    plan: &mut FastPatchPlan,
    session: Arc<Session>,
    tree: &mut bald_relink_state_map::Tree<'_>,
    threading: bool,
    scalar_graph_fixed: bool,
) -> Option<Pending> {
    if tree.get(bald_elf_incr_cet_state::COVERAGE_KEY)?.as_deref()
        != Some(bald_elf_incr_cet_state::COVERAGE)
    {
        return None;
    }
    let loaded = cache.loaded()?;
    let generation = loaded.generation;
    if generation == [0; 16] {
        return None;
    }
    let file = bald_input_cache_io::open_regular(cache.output_path()?, false).ok()?;
    // SAFETY: generic proof established this output; the view remains read-only.
    let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let kind = match image.get(18..20)? {
        [62, 0] => Kind::X64,
        [183, 0] | [0, 183] => Kind::Arm64,
        _ => return None,
    };
    let (pad, nop) = (kind.pad(), kind.nop());
    let mut overrides = bald_elf_incr_cet_state::Overrides::open(&session, tree)?;
    let mut changes = transitions::prepare(
        transitions::Context {
            cache,
            session: &session,
            image: &image,
            pad,
            nop,
            threading,
            scalar_graph_fixed,
        },
        plan,
        tree,
        &mut overrides,
    )?;
    let mut updates = Vec::new();
    let mut raw_heads = std::collections::BTreeMap::new();
    for (fi, file) in plan.output.files.iter().enumerate() {
        if file.secs.is_empty() {
            continue;
        }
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
        let mut members = match changes.members.remove(&fi) {
            Some(members) => members,
            None => codec::decode(&bytes)?,
        };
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
            Some(geometry::members(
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
            let mut current_states = std::collections::BTreeMap::new();
            if let Some(owner) = member.owner {
                for &(start, end) in &ranges {
                    current_states.extend(overrides.range(owner, start.saturating_sub(3), end)?);
                }
            }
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
                let state = if member.owner.is_some() {
                    current_states
                        .get(&head.offset)
                        .copied()
                        .unwrap_or(head.baseline)
                } else {
                    bald_elf_incr_cet_state::Record::decode(
                        &tree.get(bald_elf_incr_cet_state::key(head.offset))??,
                    )?
                    .current
                };
                let at = usize::try_from(head.offset).ok()?;
                let old = changes.old.get(&head.offset).copied().unwrap_or(state);
                if old.raw
                    && image.get(at..at.checked_add(4)?)? != if old.rewritten() { nop } else { pad }
                {
                    return None;
                }
                if old.rewritten() {
                    plan.output.originals.push(FieldWrite {
                        target: bald_input_cache_patch::FieldTarget::Section,
                        output_offset: head.offset,
                        value: u64::from(u32::from_le_bytes(pad)),
                        width: 4,
                    });
                }
                head.complete = source::full_head(data, head.section, head.value)?;
                raw_heads.insert(head.offset, (state, head.complete));
                sites.push((
                    head.offset,
                    head.complete && !state.hard && state.count == 0,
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
    let reads = raw_heads.values().filter(|(_, complete)| *complete).count();
    let preview = if reads == 0 {
        None
    } else {
        Some(bald_output_patch::preview::Preview::for_reads(&image, &plan.output, reads).ok()?)
    };
    let mut changed = Vec::new();
    for (offset, (mut state, complete)) in raw_heads {
        let at = usize::try_from(offset).ok()?;
        let raw = complete && preview.as_ref()?.read(at..at.checked_add(4)?)? == pad;
        if raw != state.raw {
            state.raw = raw;
            changed.push((offset, state));
        }
    }
    drop(preview);
    for (offset, state) in changed {
        overrides.set(tree, offset, state)?;
    }
    overrides.finish(tree)?;
    Some(Pending { session, updates })
}
