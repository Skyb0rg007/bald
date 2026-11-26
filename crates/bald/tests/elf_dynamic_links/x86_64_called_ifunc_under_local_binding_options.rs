#![cfg(target_os = "linux")]
//! An x86-64 shared library calling its own exported IFUNC, linked by
//! GNU-personality bald under `-Bsymbolic-functions`, `--dynamic-list` or
//! `--dynamic-list-data`: a PLT call stays a preemptible `JUMP_SLOT` the
//! program's definition interposes on, and a `-fno-plt` call binds locally
//! through `IRELATIVE`.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::gcc_links::GccLinks;
use bald_test_support_host_tools::have;
use std::process::Command;

#[test]
fn called_ifunc_binds_by_call_form_under_local_binding_options() {
    if !elf_x86_64_host() || !have(&["gcc", "readelf"]) {
        eprintln!("skipping: needs gcc and readelf on an x86-64 Linux ELF host");
        return;
    }
    let t = GccLinks::new();
    let gnu = t.linker_dir("gnu", "ld.bfd", None);
    t.write(
        "lib.c",
        "static long impl(long x){return x+1;} static void *res(void){return (void*)impl;} \
         long ifn(long) __attribute__((ifunc(\"res\"))); long lib_call(long x){return ifn(x);}",
    );
    t.write("main.c", "long ifn(long x){return x+100;} long lib_call(long); int main(){return lib_call(2)!=3;}");
    t.write("dl", "{ lib_call; };");
    for option in ["-Bsymbolic-functions", "--dynamic-list=dl", "--dynamic-list-data"] {
        for plt in [false, true] {
            let what = format!("{option} plt={plt}");
            let call = if plt { "-fplt" } else { "-fno-plt" };
            t.link(&gnu, "bfd", &["-shared", "-O2", "-fPIC", call, "lib.c", &format!("-Wl,{option}")], "libl.so");
            let relocations = String::from_utf8(t.run("readelf", &["-rW", "libl.so"])).unwrap();
            assert!(relocations.contains(if plt { "JUMP_SLOT" } else { "IRELATIVE" }), "{what}: {relocations}");
            t.link(&gnu, "bfd", &["main.c", "-L.", "-ll", "-Wl,-rpath,$ORIGIN"], "out");
            let status = Command::new(t.path("out")).status().unwrap();
            assert_eq!(status.code(), Some(i32::from(plt)), "{what}");
        }
    }
}
