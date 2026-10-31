//! Monotonic section-class spilling after a complete provisional address walk.
#![forbid(clippy::pub_use)]
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_layout_script_types::{MemoryRegionUsage, ScriptItem, ScriptSecPlan};
use bald_script_sections::Sections;

pub fn spill(
    script: &Sections,
    regions: &[MemoryRegionUsage],
    sections: &mut [OutputSection],
    plans: &mut [ScriptSecPlan],
    placements: &mut [&mut [Placement]],
) -> bool {
    let Some(classes) = script.classes.as_deref() else {
        return false;
    };
    for class in classes.values() {
        for pair in class.outputs.windows(2) {
            if pair[0] == pair[1] {
                continue;
            }
            let Some(source) = plans
                .iter()
                .position(|p| sections[p.out_sec].name.as_ref() == pair[0].as_bytes())
            else {
                continue;
            };
            let Some(target) = plans
                .iter()
                .position(|p| sections[p.out_sec].name.as_ref() == pair[1].as_bytes())
            else {
                continue;
            };
            let output = &sections[plans[source].out_sec];
            let Some(description) = script
                .commands()
                .iter()
                .filter_map(|c| c.output())
                .find(|d| d.name == pair[0])
            else {
                continue;
            };
            let Some(region) = description
                .region
                .as_deref()
                .and_then(|name| regions.iter().find(|r| r.name == script.region_of(name)))
            else {
                continue;
            };
            let end = u128::from(region.origin) + u128::from(region.length);
            let mut active = None;
            let mut overflow = false;
            let mut moved = Vec::new();
            let mut kept = Vec::new();
            for item in std::mem::take(&mut plans[source].items) {
                if let ScriptItem::ClassSlot { rank, end } = &item {
                    active = (!end && class.inputs.iter().any(|spec| spec.rank == *rank))
                        .then_some(*rank);
                }
                if active.is_some()
                    && let ScriptItem::Input {
                        section, advance, ..
                    } = &item
                {
                    let placement =
                        &mut placements[section.file().index()][section.section().index()];
                    overflow |= u128::from(output.addr)
                        + u128::from(placement.offset)
                        + u128::from(*advance)
                        > end;
                    if overflow {
                        placement.out_sec = plans[target].out_sec.into();
                        moved.push((active.unwrap(), item));
                        continue;
                    }
                }
                kept.push(item);
            }
            plans[source].items = kept;
            if !moved.is_empty() {
                for (rank, item) in moved.into_iter().rev() {
                    let at = plans[target].items.iter().position(|item| matches!(item, ScriptItem::ClassSlot { rank: target, end: false } if *target == rank)).expect("class spill target selector") + 1;
                    plans[target].items.insert(at, item);
                }
                // Replay computes exact alignment and size on the next address walk.
                plans[source].order_groups.clear();
                plans[target].order_groups.clear();
                return true;
            }
        }
    }
    false
}
