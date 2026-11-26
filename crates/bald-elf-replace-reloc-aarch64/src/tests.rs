use super::apply;
use crate::code::{check, stub, thunk};
use bald_elf_replace_reloc::{Context, Dynamic, Target};
use bald_elf_types::{
    R_AARCH64_ABS64, R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_CALL26, R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_CALL, R_AARCH64_TLSDESC_LD64_LO12,
    R_AARCH64_TLSGD_ADR_PAGE21, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
    R_AARCH64_TLSLE_ADD_TPREL_HI12, R_AARCH64_TLSLE_ADD_TPREL_LO12_NC,
};

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn read(code: &[u8]) -> Vec<u32> {
    code.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect()
}

fn context(pie: bool, thread_pointer: Option<u64>) -> Context {
    Context { pie, shared: false, relax: true, lld: false, thread_pointer }
}

#[test]
fn calls_reach_definitions_and_go_nowhere_for_unbound_weak_names() {
    let mut code = words(&[0x9400_0000]);
    let target = Target { address: 0x2000, ..Target::default() };
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_CALL26, 0, 0), &target, &context(true, None)), Ok(None));
    assert_eq!(read(&code), [0x9400_0400]);
    // Out of a branch's reach, a full link makes a veneer.
    let far = Target { address: 0x1000_0000, ..Target::default() };
    assert!(apply(&mut code, 0x1000, (R_AARCH64_CALL26, 0, 0), &far, &context(true, None)).is_err());
    let weak = Target { weak_undefined: true, ..Target::default() };
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_CALL26, 0, 0), &weak, &context(true, None)), Ok(None));
    assert_eq!(read(&code), [0xd503_201f]);
}

#[test]
fn pointers_in_a_pie_need_dynamic_relocations() {
    let mut data = vec![0; 8];
    let target = Target { address: 0x3000, ..Target::default() };
    let applied = apply(&mut data, 0x5000, (R_AARCH64_ABS64, 0, 8), &target, &context(true, None));
    assert_eq!(applied, Ok(Some(Dynamic::Relative(0x3008))));
    let import = Target { import: Some(7), ..Target::default() };
    let applied = apply(&mut data, 0x5000, (R_AARCH64_ABS64, 0, 8), &import, &context(true, None));
    assert_eq!(applied, Ok(Some(Dynamic::Symbolic(7, 8))));
    assert!(apply(&mut data, 0x5000, (R_AARCH64_ABS64, 0, 8), &import, &context(false, None)).is_err());
}

#[test]
fn got_loads_read_their_slot_and_direct_references_refuse_imports() {
    // adrp x0, :got:f; ldr x0, [x0, :got_lo12:f]
    let mut code = words(&[0x9000_0000, 0xf940_0000]);
    let import = Target { import: Some(3), got: Some(0x2_1238), ..Target::default() };
    let context = context(true, None);
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_ADR_GOT_PAGE, 0, 0), &import, &context), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_LD64_GOT_LO12_NC, 4, 0), &import, &context), Ok(None));
    // adrp x0, 0x21000; ldr x0, [x0, #0x238]
    assert_eq!(read(&code), [0x9000_0100, 0xf941_1c00]);
    assert!(apply(&mut code, 0x1000, (R_AARCH64_ADR_GOT_PAGE, 0, 8), &import, &context).is_err());
    assert!(apply(&mut code, 0x1000, (R_AARCH64_ADR_PREL_PG_HI21, 0, 0), &import, &context).is_err());
    let slotless = Target { address: 0x3000, ..Target::default() };
    assert!(apply(&mut code, 0x1000, (R_AARCH64_ADR_GOT_PAGE, 0, 0), &slotless, &context).is_err());
}

#[test]
fn thread_local_accesses_become_local_exec() {
    // The thread pointer is 16 bytes before a template at 0x11290.
    let context = context(true, Some(0x1_1280));
    let target = Target { address: 0x1_1294, ..Target::default() };
    // add x5, x20, #:tprel_hi12:v, lsl #12; add x5, x5, #:tprel_lo12_nc:v
    let mut code = words(&[0x9140_0285, 0x9100_00a5]);
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSLE_ADD_TPREL_HI12, 0, 0), &target, &context), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSLE_ADD_TPREL_LO12_NC, 4, 0), &target, &context), Ok(None));
    assert_eq!(read(&code), [0x9140_0285, 0x9100_50a5]);
    // adrp x3, :gottprel:v; ldr x3, [x3, :gottprel_lo12:v]
    let mut code = words(&[0x9000_0003, 0xf940_0063]);
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 0, 0), &target, &context), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 4, 0), &target, &context), Ok(None));
    // movz x3, #0, lsl #16; movk x3, #0x14
    assert_eq!(read(&code), [0xd2a0_0003, 0xf280_0283]);
    // In either order: the second relocation sees the first's rewrite.
    let mut code = words(&[0x9000_0003, 0xf940_0063]);
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 4, 0), &target, &context), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 0, 0), &target, &context), Ok(None));
    assert_eq!(read(&code), [0xd2a0_0003, 0xf280_0283]);
    // adrp x1, :gottprel:v; ldr x0, [x1, :gottprel_lo12:v] loads into another
    // register, which `movz x1`/`movk x0` would leave half-written: the full
    // link keeps its slot, so a patch declines.
    let mut code = words(&[0x9000_0001, 0xf940_0020]);
    for (kind, at) in [(R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 0), (R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 4)] {
        assert!(apply(&mut code, 0x1000, (kind, at, 0), &target, &context).is_err());
    }
    assert_eq!(read(&code), [0x9000_0001, 0xf940_0020]);
    // adrp x0, :tlsdesc:v; ldr x1, [x0, :tlsdesc_lo12:v]; add x0, x0, :tlsdesc_lo12:v; blr x1
    let mut code = words(&[0x9000_0000, 0xf940_0001, 0x9100_0000, 0xd63f_0020]);
    let kinds =
        [R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_CALL];
    for (i, kind) in kinds.into_iter().enumerate() {
        let at = if kind == R_AARCH64_TLSDESC_CALL { 12 } else { i as u64 * 4 };
        assert_eq!(apply(&mut code, 0x1000, (kind, at, 0), &target, &context), Ok(None));
    }
    // movz x0, #0, lsl #16; movk x0, #0x14; nop; nop
    assert_eq!(read(&code), [0xd2a0_0000, 0xf280_0280, 0xd503_201f, 0xd503_201f]);
}

#[test]
fn a_library_thread_local_is_read_through_its_slot_or_not_at_all() {
    let context = context(true, Some(0x1_1280));
    let import = Target { import: Some(4), got: Some(0x2_1240), ..Target::default() };
    let mut code = words(&[0x9000_0003, 0xf940_0063]);
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21, 0, 0), &import, &context), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC, 4, 0), &import, &context), Ok(None));
    assert_eq!(read(&code), [0x9000_0103, 0xf941_2063]);
    assert!(apply(&mut code, 0x1000, (R_AARCH64_TLSDESC_ADR_PAGE21, 0, 0), &import, &context).is_err());
    assert!(apply(&mut code, 0x1000, (R_AARCH64_TLSLE_ADD_TPREL_HI12, 0, 0), &import, &context).is_err());
    let own = Target { address: 0x1_1294, ..Target::default() };
    assert!(apply(&mut code, 0x1000, (R_AARCH64_TLSGD_ADR_PAGE21, 0, 0), &own, &context).is_err());
}

#[test]
fn a_stub_is_a_procedure_linkage_entry() {
    // adrp x16, 0x11000; ldr x17, [x16, #496]; add x16, x16, #0x1f0; br x17
    assert_eq!(read(&stub(0x780, 0x1_11f0).unwrap()), [0xb000_0090, 0xf940_fa11, 0x9107_c210, 0xd61f_0220]);
    assert!(stub(0x780, 0x1_11f4).is_err());
}

#[test]
fn a_thunk_branches_to_the_body_behind_a_landing_pad_where_one_is_needed() {
    assert_eq!(read(&thunk(false, 0x1000, 0x2000).unwrap()), [0x1400_0400]);
    assert_eq!(read(&thunk(true, 0x1000, 0x2000).unwrap()), [0xd503_245f, 0x1400_03ff]);
    assert_eq!(read(&thunk(false, 0x2000, 0x1000).unwrap()), [0x17ff_fc00]);
    assert!(thunk(false, 0x1000, 0x1000_0000).is_err());
}

#[test]
fn an_erratum_sequence_at_a_page_end_declines() {
    // adrp x0, .; ldr x1, [x1]; ldr x0, [x0, #8] with the adrp at 0xff8.
    let code = words(&[0x9000_0000, 0xf940_0021, 0xf940_0400, 0xd65f_03c0]);
    assert!(check(&code, 0x1_0ff8).is_err());
    assert_eq!(check(&code, 0x1_0ff0), Ok(()));
}
