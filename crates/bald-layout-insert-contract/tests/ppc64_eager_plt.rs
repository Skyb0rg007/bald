use bald_elf_types::{Arch, SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_layout_insert_contract::{
    default_order, empty_group_position, inserted_position, output_position, relro_position, target_order,
};
use bald_layout_script_types::OutSecs;

fn make_script(anchor: &str, after: bool, now: bool, norelro: bool) -> bald_script_sections::Sections {
    let mut script = bald_script_parse::parse(&format!(
        "SECTIONS {{ .marker : {{ BYTE(1) }} }} INSERT {} {anchor};",
        if after { "AFTER" } else { "BEFORE" }
    ))
    .unwrap()
    .sections
    .unwrap();
    script.z.now = now;
    script.z.norelro = norelro;
    script
}

#[test]
fn eager_ppc64_slots_have_a_distinct_default_description_before_got() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
        let dynamic = target_order(arch, Some(true), b".dynamic", 3, SHT_PROGBITS);
        let plt = target_order(arch, Some(true), b".plt", 3, SHT_PROGBITS);
        let got = target_order(arch, Some(true), b".got", 3, SHT_PROGBITS);
        assert!(dynamic < plt && plt < got);
        assert!(relro_position(arch, true, (plt, true)));
        assert!(!relro_position(arch, false, (target_order(arch, Some(false), b".plt", 3, SHT_PROGBITS), true)));
    }
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Sparc64, Arch::Sh4] {
        assert_eq!(target_order(arch, Some(true), b".plt", 3, SHT_PROGBITS), default_order(b".plt", 3, SHT_PROGBITS));
    }
}

#[test]
fn missing_plt_anchor_and_header_use_the_same_target_position() {
    for arch in [Arch::Ppc64, Arch::Ppc64Be, Arch::Ppc64V1] {
        for after in [false, true] {
            let script = make_script(".plt", after, true, false);
            let rank = target_order(arch, Some(true), b".plt", 3, SHT_PROGBITS);
            assert_eq!(inserted_position(&script, arch, 0, |_| None), Some((rank, after)));
            let mut outputs = OutSecs::default();
            let dynamic = outputs.get_sec(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            let got = outputs.get_sec(b".got", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            assert_eq!(empty_group_position(&script, arch, &outputs.secs, &[dynamic, got], b".plt", after), Some(1));
            let plt = outputs.get_sec(b".plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
            assert_eq!(output_position(&script, &outputs.secs[plt], &outputs.secs, arch), (rank, true));
        }
    }
}

#[test]
fn explicit_placement_norelro_and_lld_keep_their_existing_contracts() {
    let mut outputs = OutSecs::default();
    let plt = outputs.get_script_sec(b".plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS, 0);
    let script = make_script(".data", true, true, false);
    let position = output_position(&script, &outputs.secs[plt], &outputs.secs, Arch::Ppc64);
    assert_eq!(position, (default_order(b".data", 0, 0), true));
    assert!(!relro_position(Arch::Ppc64, true, position));
    let mut self_owned =
        bald_script_parse::parse("SECTIONS { .plt : { *(.plt) } } INSERT BEFORE .plt;").unwrap().sections.unwrap();
    self_owned.z.now = true;
    assert_eq!(
        output_position(&self_owned, &outputs.secs[plt], &outputs.secs, Arch::Ppc64),
        (target_order(Arch::Ppc64, Some(true), b".plt", 3, SHT_PROGBITS), false)
    );
    for (lld, norelro) in [(false, true), (true, false)] {
        let mut script = make_script(".plt", true, true, norelro);
        script.lld = lld;
        let expected = default_order(if lld { b".plt" } else { b".got.plt" }, 0, 0);
        assert_eq!(inserted_position(&script, Arch::Ppc64, 0, |_| None), Some((expected, true)));
    }
}
