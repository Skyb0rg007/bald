//! A `.def` export ending in a form feed, whitespace or the file's end, in
//! the DLL, its import library and a consumer, fresh and replayed from the
//! cache, against lld-link.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::rename_symbol;

#[test]
fn def_export_endings_keep_their_names_through_dll_and_consumer() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let provider = f.cc(
        "provider",
        ".text\n.globl mainCRTStartup, foo, a, \"foo\x0c\"\nmainCRTStartup:\nfoo:\na: mov $11, %eax\nret\n\"foo\x0c\": mov $22, %eax\nret\n",
        Arch::X64,
    );
    let template =
        f.cc("template", ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad __imp_lookup\n", Arch::X64);
    let template = std::fs::read(template).unwrap();
    // (export name, EXPORTS entry, what follows it)
    let cases: [(&[u8], &[u8], &[u8]); 13] = [
        (b"a", b"a\x0c", b"\n"),
        (b"a", b"a\x0c", b""),
        (b"a", b"a\x0c", b"\r\n"),
        (b"a", b"a=foo\x0c", b"\n"),
        (b"a", b"a=foo\x0c \t", b"\n"),
        (b"a", b"a=foo\x0c", b"\r\n"),
        (b"a\x0c", b"\"a\x0c\"=foo", b"\n"),
        (b"a\x0cb", b"a\x0cb=foo", b"\n"),
        (b"a\x0c", b"a\x0c=foo", b"\n"),
        (b"a", b"a=foo", b"\n"),
        (b"a", b"a=\"foo\x0c\"", b"\n"),
        (b"a", b"a=foo\x0c", b"\n; final comment\n"),
        (b"a", b"a=foo\x0c", b"\nSTACKSIZE 8192\n"),
    ];
    for (name, entry, ending) in cases {
        let definition = [&b"LIBRARY sample\nSTACKSIZE 8192\nEXPORTS\n"[..], entry, ending].concat();
        std::fs::write(f.path("x.def"), &definition).unwrap();
        let consumer = rename_symbol(&template, b"__imp_lookup", &[b"__imp_", name].concat());
        std::fs::write(f.path("consumer.obj"), consumer).unwrap();
        let case = String::from_utf8_lossy(&definition).into_owned();
        for linker in LINKERS {
            let mut previous = None;
            for repeat in 0..3 {
                f.cache = (repeat > 0).then(|| f.path("cache"));
                let output = f
                    .command(linker)
                    .env("BALD_THREADS", "1")
                    .args(["/dll", "/noentry", "/nodefaultlib", "/timestamp:0", "/out:x.dll", "/implib:x.lib"])
                    .arg("/def:x.def")
                    .arg(&provider)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{linker:?} {case:?}: {}", String::from_utf8_lossy(&output.stderr));
                let dll = Image::read(&f.path("x.dll"));
                let exports = dll.export_entries();
                assert_eq!(exports.len(), 1, "{linker:?} {case:?}");
                assert_eq!(exports[0].0, name, "{linker:?} {case:?}");
                assert_eq!(le(&dll.data[dll.optional + 72..dll.optional + 80]), 8192, "{linker:?} {case:?}");
                if let Some(previous) = previous.replace(dll.data.clone()) {
                    assert!(previous == dll.data, "{linker:?} {case:?}: cache replay differs");
                }
                f.cache = None;
                let output = f
                    .command(linker)
                    .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib", "/out:consumer.exe"])
                    .args(["consumer.obj", "x.lib"])
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{linker:?} {case:?}: {}", String::from_utf8_lossy(&output.stderr));
                let imports = Image::read(&f.path("consumer.exe")).import_entries();
                assert_eq!(imports, [(b"sample.dll".to_vec(), name.to_vec())], "{linker:?} {case:?}");
            }
        }
    }
}
