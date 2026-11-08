use bald_input_types::{MemberUnit, RawInput};
use bald_lto_symbols::initial_bindings::preserve;

#[test]
fn large_archive_without_kept_providers_preserves_every_member() {
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "lib.a(member.o)",
        archive_name_len: 5,
        rank: 1024,
        read_until: 1024.into(),
        data: &[],
        syms: &[],
        meta: &[],
    };
    let mut inputs: Vec<_> = (0..100_000).map(|_| RawInput::Member(&member)).collect();
    let names: Vec<_> = (0u32..16_384).map(u32::to_le_bytes).collect();
    let references: Vec<_> = names.iter().map(|name| name.as_slice()).collect();
    preserve(&mut inputs, &references);
    assert!(inputs.iter().all(|input| matches!(input, RawInput::Member(unit) if std::ptr::eq(*unit, &member))));
    preserve(&mut inputs, &[]);
}
