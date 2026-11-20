use super::{apply, paired};
use crate::code::{entry_slot, stub, thunk};
use bald_elf_replace_reloc::{Context, Dynamic, Paired, Target};
use bald_elf_types::{
    R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD32, R_RISCV_ALIGN, R_RISCV_BRANCH, R_RISCV_CALL_PLT, R_RISCV_GOT_HI20,
    R_RISCV_HI20, R_RISCV_JAL, R_RISCV_LO12_I, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S,
    R_RISCV_RELAX, R_RISCV_SET_ULEB128, R_RISCV_SET6, R_RISCV_SUB_ULEB128, R_RISCV_SUB6, R_RISCV_SUB32,
    R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20, R_RISCV_TPREL_ADD, R_RISCV_TPREL_HI20, R_RISCV_TPREL_LO12_I,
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

fn at(address: u64) -> Target {
    Target { address, ..Target::default() }
}

/// Apply `relocations`, each with its target, to `section` at `base`.
fn all(
    section: &mut [u8],
    base: u64,
    relocations: &[((u32, u64, i64), Target)],
    context: &Context,
) -> Result<Vec<Option<Dynamic>>, String> {
    let paired = paired(base, &mut relocations.iter().map(|&relocation| Ok(relocation)), context)?;
    let apply =
        |(relocation, target): &((u32, u64, i64), Target)| apply(section, base, *relocation, target, context, &paired);
    relocations.iter().map(apply).collect()
}

/// `auipc ra`, `jalr ra, ra`: a call as the compiler writes it.
const CALL: [u32; 2] = [0x0000_0097, 0x0000_80e7];

#[test]
fn calls_reach_definitions_entries_and_the_bodies_of_their_own_moved_functions() {
    let none = Paired::default();
    let mut code = words(&CALL);
    let call = (R_RISCV_CALL_PLT, 0, 0);
    assert_eq!(apply(&mut code, 0x1000, call, &at(0x2000), &context(true, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0000_1097, 0x0000_80e7]);
    // The function moved, and left a jump at 0x2000: its own object's
    // calls go to the body.
    let moved = Target { body: Some(0x3004), ..at(0x2000) };
    assert_eq!(apply(&mut code, 0x1000, call, &moved, &context(true, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0000_2097, 0x0040_80e7]);
    // A low part that is negative takes one more from the high part.
    assert_eq!(apply(&mut code, 0x1000, call, &at(0x2ffc), &context(true, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0000_2097, 0xffc0_80e7]);
    // Farther than the pair reaches, a full link says so.
    assert!(apply(&mut code, 0x1000, call, &at(0x1_0000_2000), &context(true, None), &none).is_err());
    assert!(apply(&mut code[..4], 0x1000, call, &at(0x2000), &context(true, None), &none).is_err());
}

#[test]
fn a_call_to_a_weak_name_nothing_defines_is_what_the_full_link_writes() {
    let none = Paired::default();
    let weak = Target { weak_undefined: true, ..Target::default() };
    let call = (R_RISCV_CALL_PLT, 0, 0);
    let mut code = words(&CALL);
    assert_eq!(apply(&mut code, 0x1000, call, &weak, &context(false, None), &none), Ok(None));
    assert_eq!(read(&code), [0xffff_f097, 0x0000_80e7]);
    // Out of reach of zero: `jalr ra, 0(zero)`.
    let mut code = words(&CALL);
    assert_eq!(apply(&mut code, 0x1_0000_0000, call, &weak, &context(false, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0000_0097, 0x0000_00e7]);
    // LLD writes the addend.
    let mut code = words(&CALL);
    let lld = Context { lld: true, ..context(false, None) };
    assert_eq!(apply(&mut code, 0x1000, call, &weak, &lld, &none), Ok(None));
    assert_eq!(read(&code), CALL);
}

#[test]
fn a_low_part_reads_the_value_of_the_high_part_it_names() {
    // auipc a0; addi a0, a0; sd a1, 0(a0): the low parts' symbol is the
    // label of the auipc, at the section's start.
    let pair = [0x0000_0517, 0x0005_0513, 0x00b5_3023];
    let label = at(0x10000);
    let relocations = |target: Target| {
        [
            ((R_RISCV_PCREL_HI20, 0, 0), target),
            ((R_RISCV_RELAX, 0, 0), Target::default()),
            ((R_RISCV_PCREL_LO12_I, 4, 0), label),
            ((R_RISCV_PCREL_LO12_S, 8, 0), label),
        ]
    };
    let mut code = words(&pair);
    assert!(all(&mut code, 0x10000, &relocations(at(0x12345)), &context(true, None)).is_ok());
    assert_eq!(read(&code), [0x0000_2517, 0x3455_0513, 0x34b5_32a3]);
    let mut code = words(&pair);
    assert!(all(&mut code, 0x10000, &relocations(at(0x12fff)), &context(true, None)).is_ok());
    assert_eq!(read(&code), [0x0000_3517, 0xfff5_0513, 0xfeb5_3fa3]);
    // A low part whose label is no high part's cannot be applied.
    let lone = [((R_RISCV_PCREL_LO12_I, 4, 0), label)];
    let refused = all(&mut code, 0x10000, &lone, &context(true, None)).unwrap_err();
    assert!(refused.contains("names no high part"), "{refused}");
    // Code that takes an import's address directly is a full link's.
    let import = Target { import: Some(3), ..Target::default() };
    assert!(all(&mut code, 0x10000, &relocations(import), &context(true, None)).is_err());
}

#[test]
fn got_loads_read_their_slots() {
    // auipc a5; ld a5, 0(a5)
    let load = [0x0000_0797, 0x0007_b783];
    let label = at(0x10000);
    let slot = Target { got: Some(0x20010), ..at(0x30000) };
    for kind in [R_RISCV_GOT_HI20, R_RISCV_TLS_GOT_HI20] {
        let mut code = words(&load);
        let relocations = [((kind, 0, 0), slot), ((R_RISCV_PCREL_LO12_I, 4, 0), label)];
        assert!(all(&mut code, 0x10000, &relocations, &context(true, Some(0x5000))).is_ok());
        assert_eq!(read(&code), [0x0001_0797, 0x0107_b783]);
        let mut code = words(&load);
        assert!(all(&mut code, 0x10000, &[((kind, 0, 0), at(0x30000))], &context(true, None)).is_err());
        assert!(all(&mut code, 0x10000, &[((kind, 0, 8), slot)], &context(true, None)).is_err());
    }
    let general = all(&mut words(&load), 0x10000, &[((R_RISCV_TLS_GD_HI20, 0, 0), slot)], &context(true, None));
    assert!(general.unwrap_err().contains("general-dynamic"));
}

#[test]
fn branches_reach_what_they_can_and_only_definitions() {
    let none = Paired::default();
    // beq zero, zero; jal zero
    let mut code = words(&[0x0000_0063, 0x0000_006f]);
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_BRANCH, 0, 0), &at(0x1008), &context(true, None), &none), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_JAL, 4, 0), &at(0x1804), &context(true, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0000_0463, 0x0010_006f]);
    assert!(apply(&mut code, 0x1000, (R_RISCV_BRANCH, 0, 0), &at(0x3000), &context(true, None), &none).is_err());
    assert!(apply(&mut code, 0x1000, (R_RISCV_JAL, 4, 0), &at(0x20_0000), &context(true, None), &none).is_err());
    let import = Target { import: Some(1), ..at(0x1100) };
    assert!(apply(&mut code, 0x1000, (R_RISCV_JAL, 4, 0), &import, &context(true, None), &none).is_err());
}

#[test]
fn absolute_and_thread_pointer_pairs_hold_their_values() {
    let none = Paired::default();
    // lui a5; addi a5, a5
    let pair = [0x0000_07b7, 0x0007_8793];
    let mut code = words(&pair);
    let value = at(0x12fff);
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_HI20, 0, 0), &value, &context(false, None), &none), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_LO12_I, 4, 0), &value, &context(false, None), &none), Ok(None));
    assert_eq!(read(&code), [0x0001_37b7, 0xfff7_8793]);
    assert!(apply(&mut code, 0x1000, (R_RISCV_HI20, 0, 0), &value, &context(true, None), &none).is_err());
    // Local-exec: the thread pointer is at the template's start.
    let mut code = words(&pair);
    let local = at(0x5010);
    let tls = context(true, Some(0x5000));
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_TPREL_HI20, 0, 0), &local, &tls, &none), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_TPREL_ADD, 4, 0), &local, &tls, &none), Ok(None));
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_TPREL_LO12_I, 4, 0), &local, &tls, &none), Ok(None));
    assert_eq!(read(&code), [0x0000_07b7, 0x0107_8793]);
    assert!(apply(&mut code, 0x1000, (R_RISCV_TPREL_HI20, 0, 0), &local, &context(true, None), &none).is_err());
    let import = Target { import: Some(2), ..Target::default() };
    assert!(apply(&mut code, 0x1000, (R_RISCV_TPREL_HI20, 0, 0), &import, &tls, &none).is_err());
}

#[test]
fn pointers_in_a_pie_need_dynamic_relocations() {
    let none = Paired::default();
    let mut data = vec![0; 8];
    let pie = context(true, None);
    assert_eq!(
        apply(&mut data, 0x5000, (R_RISCV_64, 0, 8), &at(0x3000), &pie, &none),
        Ok(Some(Dynamic::Relative(0x3008)))
    );
    assert_eq!(data, 0x3008u64.to_le_bytes());
    let import = Target { import: Some(7), ..Target::default() };
    assert_eq!(apply(&mut data, 0x5000, (R_RISCV_64, 0, 4), &import, &pie, &none), Ok(Some(Dynamic::Symbolic(7, 4))));
    assert!(apply(&mut data, 0x5000, (R_RISCV_64, 0, 4), &import, &context(false, None), &none).is_err());
    assert_eq!(apply(&mut data, 0x5000, (R_RISCV_32_PCREL, 4, 0), &at(0x4000), &pie, &none), Ok(None));
    assert_eq!(data[4..], (-0x1004i32).to_le_bytes());
}

#[test]
fn label_distances_are_set_and_subtracted_in_their_fields() {
    let (first, second) = (at(0x2000), at(0x2010));
    let pie = context(true, None);
    // A range of four bytes; an advance in six bits under its opcode; a
    // ULEB128 the assembler padded to two bytes.
    let mut data = vec![0, 0, 0, 0, 0x40, 0x80, 0x00];
    let relocations = [
        ((R_RISCV_ADD32, 0, 0), second),
        ((R_RISCV_SUB32, 0, 0), first),
        ((R_RISCV_SET6, 4, 0), second),
        ((R_RISCV_SUB6, 4, 0), first),
        ((R_RISCV_SET_ULEB128, 5, 0), second),
        ((R_RISCV_SUB_ULEB128, 5, 0), first),
    ];
    assert!(all(&mut data, 0x9000, &relocations, &pie).is_ok());
    assert_eq!(data, [0x10, 0, 0, 0, 0x50, 0x90, 0x00]);
    // A distance its field cannot hold is refused.
    let mut short = vec![0x00];
    let far = [((R_RISCV_SET_ULEB128, 0, 0), at(0x2100)), ((R_RISCV_SUB_ULEB128, 0, 0), first)];
    assert!(all(&mut short, 0x9000, &far, &pie).is_err());
}

#[test]
fn padding_a_patch_did_not_trim_stands_only_where_it_aligns() {
    let none = Paired::default();
    let mut code = vec![0; 8];
    let pie = context(true, None);
    assert_eq!(apply(&mut code, 0x1000, (R_RISCV_ALIGN, 2, 2), &Target::default(), &pie, &none), Ok(None));
    assert!(apply(&mut code, 0x1000, (R_RISCV_ALIGN, 4, 2), &Target::default(), &pie, &none).is_err());
    assert_eq!(code, [0; 8]);
}

#[test]
fn stubs_are_linkage_entries_and_thunks_jump_to_the_body() {
    let entry = stub(0x1000, 0x3008).unwrap();
    assert_eq!(read(&entry), [0x0000_2e17, 0x008e_3e03, 0x000e_0367, 0x0000_0013]);
    assert_eq!(entry_slot(entry.as_slice().try_into().unwrap(), 0x1000), Some(0x3008));
    assert_eq!(entry_slot(&[0; 16], 0x1000), None);
    assert!(stub(0x1000, 0x1_0000_0000).is_err());
    // Near, a jump that changes no register; far, one through t3.
    assert_eq!(read(&thunk(0x1000, 0x1800).unwrap()), [0x0010_006f, 0]);
    assert_eq!(read(&thunk(0x1800, 0x1000).unwrap()), [0x801f_f06f, 0]);
    assert_eq!(read(&thunk(0x1000, 0x40_1000).unwrap()), [0x0040_0e17, 0x000e_0067]);
    assert_eq!(read(&thunk(0x40_1000, 0x1004).unwrap()), [0xffc0_0e17, 0x004e_0067]);
    assert!(thunk(0x1000, 0x1801).is_err());
    assert!(thunk(0x1000, 0x1_0000_1000).is_err());
}
