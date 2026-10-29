use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::SegmentRules;
use bald_layout_script_state::{PassInputs, ScriptLayoutInputs};
use bald_layout_script_types::{OutSecs, ScriptSecPlan};

fn validate(outputs: usize, order: &[u32], plans: &[u32]) -> anyhow::Result<()> {
    let mut sections = OutSecs::default();
    for _ in 0..outputs {
        sections.add_unique(b".payload", 2, 1);
    }
    let order: Vec<_> = order
        .iter()
        .copied()
        .map(OutputSectionId::from_u32)
        .collect();
    let plans: Vec<_> = plans
        .iter()
        .copied()
        .map(|id| ScriptSecPlan {
            input_policy: 0,
            memory_eligible: false,
            zero_contents: false,
            address_sensitive: false,
            out_sec: OutputSectionId::from_u32(id),
            subalign: None,
            items: Vec::new(),
            order_groups: Vec::new(),
        })
        .collect();
    bald_layout_script_replay::validation::validate(
        &sections.secs,
        &[],
        &PassInputs {
            reserved_loads: 0,
            empty_retention: Default::default(),
            reuse: None,
            layout: ScriptLayoutInputs {
                early_defined: None,
                sections: &Default::default(),
                order: &order,
                script_dots: &[],
                object_symbols: &Default::default(),
                provided_symbols: &Default::default(),
                base: 0x400000,
                page: 4096,
                segments: SegmentRules::gnu(true),
                headerless: false,
                load_headers: false,
                always_made: &[],
            },
            plans: &plans,
            anchors: &[],
            dots: &Default::default(),
            previous_sections: &Default::default(),
            previous_relro_len: None,
            previous_symbols: None,
            headers_size: 0,
            assign_addresses: true,
            relocatable: false,
            lld: false,
            injected_tails: &[],
            linker_made: &[],
        },
    )
}

#[test]
fn ordered_output_can_have_one_independent_replay_plan() {
    validate(2, &[1, 0], &[0, 1]).unwrap();
    validate(2, &[0], &[1]).unwrap();
    validate(0, &[], &[]).unwrap();
}

#[test]
fn duplicate_order_and_duplicate_plan_have_distinct_diagnostics() {
    assert!(
        validate(2, &[1, 1], &[1])
            .unwrap_err()
            .to_string()
            .contains("occurs twice in script order")
    );
    assert!(
        validate(2, &[0, 1], &[1, 1])
            .unwrap_err()
            .to_string()
            .contains("multiple script replay plans")
    );
}

#[test]
fn order_and_plan_indices_are_checked_before_access() {
    assert!(
        validate(1, &[1], &[])
            .unwrap_err()
            .to_string()
            .contains("order names missing output section 1")
    );
    assert!(
        validate(1, &[0], &[1])
            .unwrap_err()
            .to_string()
            .contains("plan names missing output section 1")
    );
}
