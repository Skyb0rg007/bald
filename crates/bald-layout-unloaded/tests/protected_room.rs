use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_merge_types::OutputSection;
use bald_layout_unloaded::{protected, protected_room};

fn section(name: &[u8], size: u64) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | SHF_WRITE,
        size,
        sh_type: SHT_PROGBITS,
        align: 8,
        mbind_node: 0,
        script_command: None,
        entsize: 0,
        addr: 0,
        lma: Default::default(),
        offset: Default::default(),
        rank: 34,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

#[test]
fn aarch64_reserve_preserves_small_pic_ifunc_reach_and_uses_the_same_recorded_size() {
    let mut outputs = [section(b".got", 8), section(b".igot", 8192), section(b".data.rel.ro", 65536)];
    let room = protected(&outputs, Arch::Aarch64, 8);
    assert!(room > 0 && room < 32768);
    assert!(0xfff + 16 + room + outputs[1].align - 1 + outputs[1].size <= 32768);
    protected_room(true, Arch::Aarch64, 8, &mut outputs);
    assert_eq!(outputs[0].size, 16 + room);
    assert_eq!(protected(&outputs, Arch::Aarch64, 8), room, "publishing must recover the identical reserve");
    assert_eq!(protected(&outputs, Arch::X86_64, 8), 32768, "other architectures keep the original reserve");
}

#[test]
fn hosted_got_inputs_and_exhausted_reach_keep_zero_capacity() {
    for (got_size, slot_size, hosted) in [(8200, 8192, true), (8, 28672, false)] {
        let mut outputs = [section(b".got", got_size), section(b".igot", slot_size), section(b".data.rel.ro", 65536)];
        if hosted {
            outputs[0].inputs.add_ordinary();
        }
        assert_eq!(protected(&outputs, Arch::Aarch64, 8), 0);
        protected_room(true, Arch::Aarch64, 8, &mut outputs);
        assert_eq!(outputs[0].size, (got_size + 15) & !15);
        assert_eq!(protected(&outputs, Arch::Aarch64, 8), 0);
    }
}

#[test]
fn ordinary_links_leave_got_geometry_unchanged() {
    let mut outputs = [section(b".got", 8), section(b".igot", 8192), section(b".data.rel.ro", 65536)];
    protected_room(false, Arch::Aarch64, 8, &mut outputs);
    assert_eq!(outputs[0].size, 8);
}
