//! Use the layout's actual dedup decisions, including mixed alignment.
use bald_icf_types::Target;
use bald_input_types::InputSectionId;
use bald_layout_bin_merge_core::merge_index::MergeIndex;
use bald_layout_bin_merge_dedup::{PreDedup, PreDedupN, Prescanned};

pub struct MergeTargets<'a> {
    prescan: Option<&'a Prescanned<'a>>,
    index: MergeIndex,
}

impl<'a> MergeTargets<'a> {
    pub fn new(files: usize, prescan: Option<&'a Prescanned<'a>>) -> Self {
        Self {
            prescan,
            index: MergeIndex::new(
                files,
                prescan
                    .into_iter()
                    .flat_map(|p| p.merge_inputs.iter())
                    .map(|id| (id.file().index(), id.section().index())),
            ),
        }
    }

    pub fn target(&self, section: InputSectionId, offset: u64, extra: u64) -> Target {
        let mapped = self
            .index
            .get(section.file().index(), section.section().index())
            .zip(self.prescan)
            .and_then(|(input, prescan)| match &prescan.dedup {
                PreDedup::Small(pd) => target(pd, input.index(), offset, extra),
                PreDedup::Large(pd) => target(pd, input.index(), offset, extra),
            });
        mapped.unwrap_or(Target::UnmappedMerge(section, offset, extra))
    }
}

fn target<const OFFSETS: usize>(
    pd: &PreDedupN<'_, OFFSETS>,
    input: usize,
    offset: u64,
    extra: u64,
) -> Option<Target> {
    let fragments = pd.fragments(input);
    let index = fragments
        .partition_point(|f| u64::from(f.in_off) <= offset)
        .checked_sub(1)?;
    let fragment = fragments[index];
    let delta = offset - u64::from(fragment.in_off);
    if delta >= u64::from(fragment.len) {
        return None;
    }
    // Shard-local offsets remain distinct through liveness compaction and
    // rebasing. Identical bytes can occupy several offsets for alignment.
    let namespace = (pd.sec_ni[input].index() as u64) << 8 | u64::from(fragment.shard);
    Some(Target::Merge(
        namespace,
        u64::from(fragment.out_off) + delta,
        extra,
    ))
}
