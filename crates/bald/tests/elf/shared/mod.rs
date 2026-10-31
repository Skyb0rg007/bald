#![cfg(not(windows))]

//! ELF end-to-end tests: shared.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{
    GLIBC_DIR, bald_as_ld, glibc_static_available, link_via_gcc,
};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{
    assert_success, compile_with, dynsym_defines, readelf_ok, run_with_library_path, with_bald,
};
use bald_test_support_dynamic::elf_dynamic::{
    bald_shared_lib, clang_llvmgold_available, interposition_outcome,
};
use bald_test_support_elf::elf_fixtures::PLAIN;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

mod archive_policy;
mod cet;
mod clang_lto;
mod copy_slots;
mod corpus_exports;
mod crel;
mod dyn_layout;
mod exports;
mod gc_imports;
mod gnu_ld_semantics;
mod ifunc_exports;
mod lto_plugin_inputs;
mod lto_resolution;
mod lto_symbol_rules;
mod mold_regressions;
mod needed_libraries;
mod options;
mod parallel_symbols;
mod plugin_lto;
mod provider_audit;
mod relocatable;
mod relro;
mod relro_matrix;
mod retpoline;
mod script_symbols;
mod size_got32;
mod symbol_policy;
mod symbol_versioning;
mod textrel;
mod tls;
mod weak_calls;
mod z_keywords;

/// Run `command`, asserting success with the command line in the message.
fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Link `mainsrc` against `-l<lib>` from the test directory and run it there.
fn run_against(t: &TestDir, mainsrc: &Path, lib: &str) -> Output {
    let dir = t.dir.path().to_str().unwrap();
    let exe = t.path("m.out");
    output_ok(
        Command::new("gcc")
            .arg("-o")
            .arg(&exe)
            .arg(mainsrc)
            .args(["-L", dir, &format!("-l{lib}")]),
        "gcc",
    );
    run_with_library_path(&exe, dir)
}

/// Select the personality explicitly when GNU ld and LLD differ.
fn personality_linker(t: &TestDir, lld: bool) -> PathBuf {
    let path = t.path(if lld { "ld.lld" } else { "ld" });
    if !path.exists() {
        bald_test_support_base::fs::make_file_link(bald_executable(), &path).unwrap();
    }
    path
}
fn personality_driver(t: &TestDir, driver: &str, lld: bool) -> Command {
    personality_linker(t, lld);
    let mut command = Command::new(driver);
    command.arg(format!("-B{}", t.dir.path().display()));
    command.arg(if lld { "-fuse-ld=lld" } else { "-fuse-ld=bfd" });
    if !lld && !t.path("ld.bfd").exists() {
        bald_test_support_base::fs::make_file_link(bald_executable(), t.path("ld.bfd")).unwrap();
    }
    command
}
