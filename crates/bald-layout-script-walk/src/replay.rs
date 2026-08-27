use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::Replayed;
use bald_layout_script_types::ReplayOut;

pub fn collect(
    replay: Vec<ReplayOut>,
    outsecs: &[OutputSection],
    commons_base: Option<(OutputSectionId, u64)>,
) -> Replayed {
    let mut combined = Replayed {
        commons_base,
        ..Default::default()
    };
    for mut section in replay {
        combined.dots.append(&mut section.dots);
        combined.data.append(&mut section.data);
        for fill in section.fills {
            if !outsecs[fill.out_sec.index()].is_nobits() {
                combined.fills.push(fill);
            }
        }
    }
    combined
}
