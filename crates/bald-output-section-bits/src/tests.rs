use super::{BackendMetadata, HostedInputs, ScriptInputPolicy};

#[test]
fn hosted_inputs_record_clearing_only_when_hosting() {
    let mut inputs = HostedInputs::NONE;
    inputs.set_cleared(true);
    assert!(!inputs.cleared() && !inputs.any());
    inputs.add_merged();
    inputs.set_cleared(true);
    assert!(inputs.any() && inputs.merged() && inputs.cleared());
    inputs.set_cleared(false);
    assert!(!inputs.cleared());
}

#[test]
fn backend_metadata_keeps_alignment_and_flags_apart() {
    let generated = BackendMetadata::generated(16, true);
    assert_eq!(generated.alignment(), Some(16));
    assert!(generated.empty_payload() && !generated.progbits_property());
    let metadata = BackendMetadata::metadata(8, true);
    assert_eq!(metadata.alignment(), Some(8));
    assert!(metadata.progbits_property() && !metadata.empty_payload());
    assert_eq!(BackendMetadata::NONE.alignment(), None);
}

#[test]
fn script_input_policy_fields_are_independent() {
    let mut policy = ScriptInputPolicy::NONE;
    policy.cap_subalign(4);
    policy.cap_subalign(16);
    policy.restart(true);
    policy.set_input_type(Some(7));
    assert!(policy.allocated());
    assert_eq!(policy.input_type(1), Some(7));
    assert_eq!(policy.subalign(), Some(4));
    policy.set_input_type(Some(6));
    assert_eq!(
        policy.input_type(1),
        Some(1),
        "uncoded types read as the output's"
    );
    policy.set_input_type(None);
    assert_eq!(policy.input_type(1), None);
    policy.restart(false);
    assert!(!policy.allocated());
    assert_eq!(policy.subalign(), Some(4));
}

#[test]
fn lazy_binding_slots_do_not_become_input_hosts_or_get_cleared() {
    let mut inputs = HostedInputs::NONE;
    inputs.set_lazy_binding_slots(true);
    assert!(inputs.lazy_binding_slots());
    assert!(!inputs.any());
    inputs.add_ordinary();
    inputs.set_boundary(true);
    inputs.set_cleared(true);
    assert!(inputs.lazy_binding_slots() && inputs.boundary() && inputs.cleared());
    inputs.set_lazy_binding_slots(false);
    assert!(!inputs.lazy_binding_slots());
    assert!(inputs.any() && inputs.boundary() && inputs.cleared());
}

#[test]
fn default_descriptions_keep_zero_alignment_without_becoming_producers() {
    for align in [0, 1, 4, 8, 4096] {
        let description = BackendMetadata::default_description(align);
        assert_eq!(description.description_alignment(), Some(align));
        assert!(!description.produced());
        assert!(!description.empty_payload());
        assert!(!description.progbits_property());
        assert_eq!(description.alignment(), None);
    }
    for alignment in [1, 4, 8, 4096] {
        for ordinary in [
            BackendMetadata::generated(alignment, false),
            BackendMetadata::generated(alignment, true),
            BackendMetadata::metadata(alignment, false),
            BackendMetadata::metadata(alignment, true),
        ] {
            assert!(ordinary.produced());
            assert_eq!(ordinary.description_alignment(), None);
            assert_eq!(ordinary.alignment(), Some(alignment));
        }
    }
}
