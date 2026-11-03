//! Round-9 lld-link audit: PE/COFF images from clang's `*-pc-windows-msvc`
//! objects linked by the lld-link personality and compared with LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, has, header_field, run, tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Link `args` with the reference lld-link and with bald as lld-link into
/// `<stem>.ref.exe` and `<stem>.bald.exe`.
fn link_both(t: &P, stem: &str, args: &[&str]) -> [PathBuf; 2] {
    let mut bald = bald_as_lld_link(t.dir.path());
    bald.env("BALD_CACHE", "0");
    [(reference_lld(Flavor::LldLink), "ref"), (bald, "bald")].map(|(mut command, who)| {
        let out = t.path(&format!("{stem}.{who}.exe"));
        let output = command.current_dir(t.dir.path()).arg(format!("/out:{}", out.display())).args(args).output();
        let output = output.unwrap();
        assert!(output.status.success(), "{who}: {}", String::from_utf8_lossy(&output.stderr));
        out
    })
}

fn code_fields(image: &Path) -> (String, String) {
    (header_field(image, "SizeOfCode"), header_field(image, "BaseOfCode"))
}

/// Severity: wrong-output. Input: compiler-generated (`/MERGE:.text=.code`).
/// lld-link's `/MERGE:from=to` renames the `from` output section when no
/// `to` section exists (`Writer::mergeSections`: `from->name = toName`), so
/// the section it calls `textSec` is still the one holding the code, now
/// named `.code`, and the optional header's SizeOfCode and BaseOfCode
/// describe it (512 and 0x1000 here); a chain `/merge:.text=mycode
/// /merge:mycode=zz` renames `.text` to `zz` and merges `mycode` into it,
/// so both sections count. bald picks the code section by the name `.text`
/// and writes SizeOfCode 0 and BaseOfCode 0 for an image whose only code
/// section came from `.text` under another name (the round-3 repair of
/// `lld_size_of_code_counts_only_the_text_section` matched the name rather
/// than the section `.text` became). Tools that locate code through these
/// fields (`dumpbin`-style summaries, packers, signature scanners) see an
/// image without code.
#[test]
fn lld_link_size_of_code_follows_text_renamed_by_merge() {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "code",
        "x86_64-pc-windows-msvc",
        "\t.text\n\t.globl entry\nentry:\n\tmovl $7, %eax\n\tretq\n\t.section mycode,\"xr\"\n\t.globl other\nother:\n\t.fill 600,1,0x90\n\tretq\n",
    );
    let object = object.to_str().unwrap();
    for (index, merges) in
        [&["/merge:.text=.code"][..], &["/merge:.text=mycode", "/merge:mycode=zz"][..]].into_iter().enumerate()
    {
        let mut args = vec!["/entry:entry", "/subsystem:console", "/nodefaultlib", object];
        args.extend_from_slice(merges);
        let [reference, bald] = link_both(&t, &format!("merge{index}"), &args);
        assert_eq!(code_fields(&bald), code_fields(&reference), "{merges:?}");
    }
}

/// The padding before the image's import thunk (`jmp *[__imp_X]`): the bytes
/// between the end of the instruction before it (int3 fill skipped) and the
/// thunk.
fn padding_before_import_thunk(image: &Path) -> u64 {
    let listing = run(Command::new("llvm-objdump").arg("-d").arg(image));
    let mut previous_end = None;
    for line in listing.lines() {
        let Some((address, rest)) = line.trim_start().split_once(':') else {
            continue;
        };
        let Ok(address) = u64::from_str_radix(address, 16) else {
            continue;
        };
        let (bytes, text) = rest.split_once('\t').unwrap_or((rest, ""));
        if text.starts_with("int3") {
            continue;
        }
        if text.starts_with("jmpl\t*") {
            return address - previous_end.expect("code before the import thunk");
        }
        previous_end = Some(address + bytes.split_whitespace().count() as u64);
    }
    panic!("{}: no import thunk in\n{listing}", image.display());
}

/// Severity: wrong-output. Input: compiler-generated (`clang-cl /hotpatch
/// /Z7` objects linked with `/FUNCTIONPADMIN`, the setup hot-reload tools
/// such as Live++ require).
/// lld-link's `/FUNCTIONPADMIN` pads every hot-patchable chunk, and an
/// import thunk always is one (`ImportThunkChunk::isHotPatchable`), so on
/// i386 the `jmp *[__imp__ExitProcess@4]` thunk follows at least 5 bytes of
/// padding, room for the `jmp rel32` a hot patch writes ahead of it.
/// bald pads only the sections of objects compiled for hot patching and
/// places the thunk at the next 16-byte boundary after the code, here 1
/// byte after `mainCRTStartup`'s `ret`: a patcher that redirects the thunk
/// through its padding overwrites the end of the preceding function.
#[test]
fn lld_link_function_padding_reaches_import_thunks() {
    if !tools() || !has("llvm-dlltool") || !has("llvm-objdump") {
        eprintln!("skipping: clang, llvm-readobj, llvm-dlltool or llvm-objdump missing");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("kernel32.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess@4\n").unwrap();
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386", "-k", "-d"])
        .arg(t.path("kernel32.def"))
        .arg("-l")
        .arg(t.path("kernel32.lib")));
    let object = t.cc_flags(
        "i686-pc-windows-msvc",
        "hot.c",
        "void __stdcall ExitProcess(unsigned);\nvolatile int sink;\n\
         __declspec(noinline) int work(int x) { return x * 3 + 1; }\n\
         void mainCRTStartup(void) { sink = 1; sink = 2; sink = 3; ExitProcess(work(14)); }\n",
        &["-fms-hotpatch", "-g", "-gcodeview"],
    );
    let args = [
        "/machine:x86",
        "/entry:mainCRTStartup",
        "/subsystem:console",
        "/nodefaultlib",
        "/functionpadmin",
        object.to_str().unwrap(),
        "kernel32.lib",
    ];
    let [reference, bald] = link_both(&t, "hot", &args);
    let reference = padding_before_import_thunk(&reference);
    assert!(reference >= 5, "reference lld-link pads its import thunk with only {reference} bytes");
    let bald = padding_before_import_thunk(&bald);
    assert!(bald >= 5, "bald pads the import thunk with {bald} bytes; lld-link with {reference}");
}
