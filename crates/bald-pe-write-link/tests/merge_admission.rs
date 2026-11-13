use bald_coff::CoffObject;
use bald_pe_write_plan::PeOptions;
use bald_pe_write_types::StdcallExports;
use std::process::Command;

fn recorded(extra: &str, merge: Option<&str>, target: &str, machine: u16) -> bool {
    let t = tempfile::tempdir().unwrap();
    let input = t.path().join("input.s");
    let object = t.path().join("input.obj");
    let name = if machine == 0x14c { "_entry" } else { "entry" };
    let code = if machine == 0xaa64 {
        ".long 0x52800540,0xd65f03c0"
    } else {
        ".byte 0xb8,42,0,0,0,0xc3"
    };
    let directive = merge.map_or(String::new(), |m| {
        format!(".section .drectve,\"yn\"\n.ascii \" /merge:{m}\"\n")
    });
    std::fs::write(
        &input,
        format!(".text\n.p2align 2\n.globl {name}\n{name}: {code}\n{extra}\n{directive}"),
    )
    .unwrap();
    let result = Command::new("llvm-mc")
        .args(["-triple", target, "-filetype=obj"])
        .arg(&input)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data = std::fs::read(&object).unwrap();
    let objects = [CoffObject::parse("input.obj", &data).unwrap()];
    let options = PeOptions {
        entry: name.into(),
        machine,
        image_base: if machine == 0x14c {
            0x400000
        } else {
            0x140000000
        },
        incremental: true,
        incremental_record: true,
        incremental_generation: [7; 16],
        incremental_inputs: Some(["input.obj".to_owned()].into_iter().collect()),
        stdcall: StdcallExports {
            msvc: true,
            ..StdcallExports::default()
        },
        ..PeOptions::default()
    };
    let mut timer = bald_timing::Timer::new(false, false, std::time::Instant::now(), None, None);
    let output =
        bald_pe_write_link::link_with_pdb_timed(&objects, &[], &options, &mut timer, None).unwrap();
    assert_eq!(
        output.incremental.is_some(),
        output.incremental_state.is_some()
    );
    output.incremental_state.is_some()
}

#[test]
fn ordinary_merge_aliases_and_proved_callbacks_keep_incremental_records() {
    for (target, machine, pointer, name) in [
        ("x86_64-pc-windows-msvc", 0x8664, ".quad", "entry"),
        ("aarch64-pc-windows-msvc", 0xaa64, ".quad", "entry"),
        ("i686-pc-windows-msvc", 0x14c, ".long", "_entry"),
    ] {
        assert!(recorded("", None, target, machine));
        assert!(recorded(
            ".section .rdata,\"dr\"\n.long 7",
            Some(".rdata=.text"),
            target,
            machine
        ));
        assert!(recorded(
            ".data\n.long 7\n.bss\n.space 32",
            Some(".data=.rdata"),
            target,
            machine
        ));
        let callback = format!(
            ".section .rdata,\"dr\"\n.long 1\n.section .xdata,\"dr\"\n.long 0\n.section .CRT$XCU,\"dr\"\n{pointer} {name}"
        );
        assert!(recorded(&callback, Some(".CRT=.rdata"), target, machine));
    }
}

#[test]
fn input_owned_loader_data_and_untracked_crt_merges_remain_guarded() {
    let target = "x86_64-pc-windows-msvc";
    for (section, merge) in [
        (".idata$2", ".idata=.rdata"),
        (".tls$A", ".tls=.rdata"),
        (".CRT$Q", ".CRT=.rdata"),
        (".CRT$XCU", ".CRT=.text"),
    ] {
        let body = if section == ".idata$2" {
            ".rva lookup\n.long 0,0\n.rva dllname,iat\n.section .idata$3,\"dw\"\n.space 20\n\
             .section .idata$4,\"dw\"\nlookup:.rva hint\n.long 0\n.quad 0\n\
             .section .idata$5,\"dw\"\niat:.rva hint\n.long 0\n.quad 0\n\
             .section .idata$6,\"dr\"\nhint:.short 0\n.asciz \"ExitProcess\"\n\
             .section .idata$7,\"dr\"\ndllname:.asciz \"KERNEL32.dll\""
        } else {
            ".quad entry"
        };
        let source = format!(".section .rdata,\"dr\"\n.long 1\n.section {section},\"dr\"\n{body}");
        assert!(
            !recorded(&source, Some(merge), target, 0x8664),
            "unguarded merge: {section} {merge}"
        );
    }
}
