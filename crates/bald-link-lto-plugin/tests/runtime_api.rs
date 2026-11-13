#![cfg(target_os = "linux")]
use bald_dynamic_library::library::DynamicLibrary;
use bald_input_load::InputContext;
use bald_input_scan::retain_plugin_summary;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_link_lto_plugin::runtime::select;
use bald_resolve_extract_types::Roots;
use std::process::Command;

#[test]
fn llvm19_runtime_hints_use_fallback_without_calling_the_dangling_array_api() {
    for version in [19, 22] {
        let temp = tempfile::tempdir().unwrap();
        let source = format!(
            "#include <stddef.h>\n#include <stdlib.h>\n\
             const char *lto_get_version(void) {{ return \"LLVM version {version}.1.0\"; }}\n\
             const char **lto_runtime_lib_symbols_list(size_t *count) {{\n\
             {}\n}}\n",
            if version == 19 {
                "abort();"
            } else {
                "static const char *names[] = {\"bald_test_new_runtime\"}; *count = 1; return names;"
            }
        );
        std::fs::write(temp.path().join("runtime.c"), source).unwrap();
        let library_path = temp.path().join("libLTO.so");
        let built = Command::new("cc")
            .args(["-shared", "-fPIC"])
            .arg(temp.path().join("runtime.c"))
            .arg("-o")
            .arg(&library_path)
            .output()
            .unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let _library = DynamicLibrary::open(&library_path).unwrap();
        let storage = LinkStorage::new();
        let summaries: Vec<_> = [b"_start".as_slice(), b"memcpy", b"bald_test_new_runtime"]
            .into_iter()
            .map(|name| {
                retain_plugin_summary(&storage, storage.name_hash().keys(), 1, [LazySym::StrongDef(name)].into_iter())
            })
            .collect();
        let units: Vec<_> = summaries
            .iter()
            .enumerate()
            .map(|(index, &(symbols, metadata))| LtoUnit {
                read_until: 0,
                has_object_only: false,
                grouped: false.into(),
                name: if index == 0 { "main.o" } else { "runtime.a(member.o)" },
                archive_name_len: if index == 0 { 0 } else { 9 },
                archive_offset: None,
                rank: index as u32 * 2,
                data: &[],
                syms: Some(symbols),
                meta: metadata,
                lazy: index != 0,
            })
            .collect();
        let raw: Vec<_> = units.iter().map(RawInput::Lto).collect();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        let plugin = temp.path().join("LLVMgold.so");
        let selected =
            select(&context, &raw, Roots { ld_lld: true, ..Default::default() }, plugin.to_str(), false, None)
                .unwrap()
                .unwrap();
        assert_eq!(selected.selection.live, [true, version == 19, version == 22], "LLVM {version}");
        assert_eq!(selected.runtime._library.is_some(), version == 22);
    }
}
