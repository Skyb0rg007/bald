use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use bald_pe_write_types::StdcallExports;

fn record(extra: &str, i386: bool) -> bool {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("input.s");
    let output = temp.path().join("input.o");
    std::fs::write(&input, format!(".text\n.globl start\nstart: movl $10, %eax\nret\n{extra}")).unwrap();
    let triple = if i386 { "i686-windows-gnu" } else { "x86_64-windows-gnu" };
    let compiled = bald_test_support_pe::pe::assembler(triple).arg("-o").arg(&output).arg(&input).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let bytes = std::fs::read(output).unwrap();
    let objects = [CoffObject::parse("input.o", &bytes).unwrap()];
    let options = PeOptions {
        entry: "start".into(),
        incremental: true,
        incremental_record: true,
        mingw_section_names: true,
        machine: if i386 { 0x14c } else { 0x8664 },
        image_base: if i386 { 0x400000 } else { 0x140000000 },
        stdcall: StdcallExports { msvc: true, mingw: true, ..StdcallExports::default() },
        ..PeOptions::default()
    };
    let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
    bald_pe_write_link::link_with_pdb_timed(&objects, &[], &options, &mut timer, None)
        .unwrap()
        .incremental_state
        .is_some()
}

#[test]
fn only_generated_empty_mingw_runtime_lists_gain_native_state() {
    assert!(record("", false));
    assert!(record("", true));
    for extra in [".section .ctors,\"dw\"\n.quad start\n", ".section .ctors.100,\"dw\"\n", ".section .dtors,\"dw\"\n"] {
        assert!(!record(extra, false), "input-owned list was admitted: {extra}");
    }
}
