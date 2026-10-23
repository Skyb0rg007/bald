use bald_pe_incr_model::{OutputState, output_for, permission_routing_changed};

#[test]
fn permission_edits_cannot_hide_behind_another_owners_flags() {
    let outputs = [output(b".custom", 0xc0000040, 0x1000)];
    assert!(permission_routing_changed(
        &outputs,
        &[0x40000040],
        &[0xc0000040]
    ));
    assert!(permission_routing_changed(
        &outputs,
        &[0xc0000040],
        &[0x40000040]
    ));
    assert!(!permission_routing_changed(
        &outputs,
        &[0xc0000040],
        &[0xc0000040]
    ));
}

#[test]
fn retiring_a_permission_variant_changes_same_named_output_routing() {
    let outputs = [
        output(b".custom", 0x40000040, 0x1000),
        output(b".custom", 0xc0000040, 0x2000),
    ];
    let both = [0x40000040, (1u64 << 32) | 0xc0000040];
    assert!(permission_routing_changed(&outputs, &both, &both[..1]));
    assert!(!permission_routing_changed(&outputs, &both, &both));
    assert!(!permission_routing_changed(&outputs, &both, &[]));
}

fn output(name: &[u8], chars: u32, rva: u64) -> OutputState {
    OutputState {
        name: name.to_vec(),
        chars,
        rva,
        file_off: 0,
        size: 4,
        reserve: (4, 64),
        cursor: 4,
    }
}

#[test]
fn same_name_variants_retain_their_permissions_after_an_explicit_merge() {
    let mut outputs = vec![
        output(b".data", 0xc0000040, 0x1000),
        output(b".data", 0xd0000040, 0x2000),
        output(b"target", 0x40000040, 0x3000),
    ];
    assert_eq!(output_for(&outputs, &[], b".data$a", 0xc0300040), Some(0));
    assert_eq!(output_for(&outputs, &[], b".data$b", 0xd0300040), Some(1));
    assert_eq!(output_for(&outputs, &[], b".data$x", 0x60000020), None);
    outputs[0].rva = 0;
    let merges = [(b".data".to_vec(), 2)];
    assert_eq!(
        output_for(&outputs, &merges, b".data$a", 0xc0300040),
        Some(2)
    );
    assert_eq!(
        output_for(&outputs, &merges, b".data$b", 0xd0300040),
        Some(1)
    );
}

#[test]
fn a_unique_gnu_output_keeps_its_combined_characteristics() {
    let outputs = [output(b".data", 0xd0000040, 0x1000)];
    assert_eq!(output_for(&outputs, &[], b".data$a", 0xc0300040), Some(0));
}
