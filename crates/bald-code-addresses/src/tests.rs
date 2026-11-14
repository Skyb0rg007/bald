use super::{arm64, arm64_references, relocation_sites, riscv, riscv_references, x86, x86_64_references};

#[test]
fn moved_x86_64_code_names_only_what_its_leas_compute() {
    // lea 3(%rip),%rax; ret; nop; nop; ret: the second ret, at offset 10.
    let lea = [0x48, 0x8d, 0x05, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    assert_eq!(x86_64_references(&lea, false, |_| false), Some(vec![10]));
    assert_eq!(x86_64_references(&lea, false, relocation_sites([3].into_iter())), Some(Vec::new()));
    // A recursion binds to the code that moves with it.
    let recursion = [0x55, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0x5d, 0xc3];
    assert_eq!(x86_64_references(&recursion, false, |_| false), Some(Vec::new()));
    // CALL next; POP: the PC itself, in any register arithmetic after.
    let capture = [0xe8, 0, 0, 0, 0, 0x58, 0xc3];
    assert_eq!(x86_64_references(&capture, false, |_| false), None);
    assert_eq!(x86_64_references(&capture, false, relocation_sites([1].into_iter())), Some(Vec::new()));
    // movq $0,-0x18(%rbp) ends in the same five bytes: a compiler's code
    // is not taken for a capture, and its LEAs are still what it names.
    let store = [0x48, 0xc7, 0x45, 0xe8, 0, 0, 0, 0, 0x48, 0x8d, 0x05, 1, 0, 0, 0, 0x90, 0xc3];
    assert_eq!(x86_64_references(&store, false, |_| false), None);
    assert_eq!(x86_64_references(&store, true, |_| false), Some(vec![16]));
}

#[test]
fn local_calls_expose_return_addresses_beyond_an_immediate_pop() {
    for bytes in [
        // CALL next; MOV (%rsp),%rax; ADD $8,%rsp; RET.
        &[0xe8, 0, 0, 0, 0, 0x48, 0x8b, 0x04, 0x24, 0x48, 0x83, 0xc4, 8, 0xc3][..],
        // A landing pad can precede the instruction that reads the return PC.
        &[0xe8, 0, 0, 0, 0, 0xf3, 0x0f, 0x1e, 0xfa, 0x58, 0xc3],
        // i386 CALL next; MOV (%esp),%eax; ADD $4,%esp; RET.
        &[0xe8, 0, 0, 0, 0, 0x8b, 0x04, 0x24, 0x83, 0xc4, 4, 0xc3],
    ] {
        for wide in [false, true] {
            assert!(x86(bytes, wide, |_| false));
            assert!(!x86(bytes, wide, relocation_sites([1].into_iter())));
        }
    }
}

#[test]
fn call_displacement_bytes_do_not_invent_in_body_targets() {
    for bytes in [
        [0xe8, 0xff, 0xff, 0xff, 0x7f, 0x58],
        [0xe8, 0, 0, 0, 0x80, 0x58],
        [0xe8, 1, 0, 0, 0, 0x58], // destination is just past the body
    ] {
        assert!(!x86(&bytes, true, |_| false));
    }
}

#[test]
fn arm64_pc_pages_and_local_link_registers_need_physical_addresses() {
    for word in [0x1000_0000u32, 0x9000_0000, 0x9400_0001] {
        let bytes = word.to_le_bytes();
        assert!(arm64(&bytes, |_| false));
        assert!(!arm64(&bytes, relocation_sites([0].into_iter())));
    }
    for word in [0x1400_0001u32, 0xd65f_03c0, 0x9100_0000] {
        assert!(!arm64(&word.to_le_bytes(), |_| false));
    }
}

#[test]
fn relocation_cursor_handles_duplicate_unsorted_and_rewound_queries() {
    let mut contains = relocation_sites([19, 1, 1, 8, 32].into_iter());
    for query in [0, 1, 8, 19, 20, 32, 8, 1, 0, 32] {
        assert_eq!(contains(query), [1, 8, 19, 32].contains(&query));
    }
}

#[test]
fn arm64_adrs_name_the_offsets_they_compute() {
    let words = |words: &[u32]| words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>();
    // adr x1, .+8; nop; ret
    let code = words(&[0x1000_0041, 0xd503_201f, 0xd65f_03c0]);
    assert_eq!(arm64_references(&code, |_| false), Some(vec![8]));
    // A relocated ADR names its symbol, not an offset.
    assert_eq!(arm64_references(&code, |at| at == 0), Some(Vec::new()));
    // adr x0, .-4 at the start names nothing of the section.
    assert_eq!(arm64_references(&words(&[0x10ff_ffe0]), |_| false), None);
    // adrp x0, . without a relocation: the page is the place's.
    assert_eq!(arm64_references(&words(&[0x9000_0000]), |_| false), None);
    // bl .+8 into the body moves with it.
    assert_eq!(arm64_references(&words(&[0x9400_0002, 0xd503_201f, 0xd65f_03c0]), |_| false), Some(Vec::new()));
}

#[test]
fn riscv_code_takes_its_address_only_where_the_link_can_see() {
    let code = |parts: &[&[u8]]| parts.concat();
    let (auipc, addi, jal_ra, jump) = (0x0000_0517u32, 0x0005_0513u32, 0x0080_00efu32, 0x0080_006fu32);
    // c.addi a0, 1; auipc a0; addi a0, a0: instructions of two bytes and four.
    let taken = code(&[&[0x05, 0x05], &auipc.to_le_bytes(), &addi.to_le_bytes()]);
    assert_eq!(riscv_references(&taken, |_| false), None);
    assert!(riscv(&taken, |_| false));
    // A relocated one names its symbol, whatever instruction boundaries
    // a scan from another offset would see.
    assert_eq!(riscv_references(&taken, |at| at == 2), Some(Vec::new()));
    assert!(!riscv(&taken, relocation_sites([2].into_iter())));
    // A call the assembler bound moves with what it calls, but leaves a
    // return address; a jump leaves none.
    let bound = code(&[&jal_ra.to_le_bytes(), &jump.to_le_bytes(), &[0x82, 0x80]]);
    assert_eq!(riscv_references(&bound, |_| false), Some(Vec::new()));
    assert!(riscv(&bound, |_| false));
    assert!(!riscv(&bound[4..], |_| false));
}
