#[cfg(test)]
mod metadata_tests {
    use bald_llvm_wasm_metadata::wasm_metadata::Reader;

    use bald_llvm_lto_types::ModuleMetadata;

    use bald_llvm_lto_worker::worker;
    use std::{borrow::Cow, path::Path};
    use std::{collections::BTreeMap, process::Command};
    #[test]
    #[ignore = "requires packaged SDK and matching Clang; run --test metadata -- --ignored"]
    fn resolution_fields_match_liblto_reader() {
        let backend = std::env::var_os("BALD_TEST_WASM_METADATA_BACKEND")
            .expect("packaged SDK required: set BALD_TEST_WASM_METADATA_BACKEND");
        let clang = std::env::var_os("BALD_TEST_CLANG").expect("matching Clang required");
        let backend = bald_llvm_lto_worker::worker::Backend::discover(Some(Path::new(&backend)), false)
            .unwrap()
            .unwrap();
        let liblto = bald_llvm_lto::Session::open(&backend.library).unwrap();
        let reader = Reader::open(&backend.helper, &liblto.version().unwrap()).unwrap();
        {
            for triple in [
                b"wasm32-unknown-emscripten".as_slice(),
                b"wasm64-unknown-emscripten",
            ] {
                let symbols = reader.runtime_libcalls(triple, &[]).unwrap();
                assert!(symbols.iter().any(|name| name == "memcpy"));
                assert!(symbols.iter().any(|name| name == "__divti3"));
                assert!(symbols.iter().all(|name| !name.is_empty()));
            }
        }
        assert!(Reader::open(&backend.helper, "LLVM version 0.0.0").is_err());
        let directory = tempfile::tempdir().unwrap();
        {
            let compiler =
                bald_llvm_lto_bridge::Compiler::open(&backend.helper, &liblto.version().unwrap()).unwrap();
            use bald_llvm_lto_types::Module;
            use bald_llvm_lto_worker::worker::Options;
            use bald_llvm_lto_worker::worker::Request;
            use bald_llvm_lto_types::Resolutions;
            let encode = |modules: &[Module<'_>]| {
                let records: Vec<_> = modules
                    .iter()
                    .map(|m| bald_lto_protocol::Module {
                        identifier: Cow::Borrowed(m.identifier),
                        symbols: &m.resolutions,
                    })
                    .collect();
                bald_lto_protocol::encode(
                    &bald_lto_protocol::Config {
                        opt: 2,
                        cgo: 2,
                        threads: 2,
                        partitions: 1,
                        ..Default::default()
                    },
                    &records,
                )
                .unwrap()
            };
            let invalid = [Module {
                identifier: "bad.o",
                bytes: b"not bitcode",
                resolutions: Resolutions::Ordered(vec![]),
            }];
            assert!(compiler
                .run(&encode(&invalid), &[])
                .unwrap_err()
                .to_string()
                .contains("input count"));
            assert!(compiler.run(&encode(&invalid), &invalid).is_err());
            let source = directory.path().join("configured.c");
            let object = source.with_extension("o");
            std::fs::write(&source, "int result(void) { return 42; }").unwrap();
            let output = directory.path().join("configured.wasm");
            for width in [32, 64] {
                for mode in ["full", "thin"] {
                    assert!(Command::new(&clang)
                        .args([
                            format!("--target=wasm{width}"),
                            format!("-flto={mode}"),
                            "-O2".into(),
                            "-c".into()
                        ])
                        .arg(&source)
                        .arg("-o")
                        .arg(&object)
                        .status()
                        .unwrap()
                        .success());
                    let bytes = std::fs::read(&object).unwrap();
                    let metadata = reader.read(&bytes).unwrap().unwrap();
                    let mut modules = [Module {
                        identifier: "configured.o",
                        bytes: &bytes,
                        resolutions: Resolutions::Ordered(vec![7; metadata.symbols.len()]),
                    }];
                    let opts = Options::default();
                    let cache = directory.path().join(format!("cache-{width}-{mode}"));
                    let run = |modules: &[Module<'_>]| {
                        bald_llvm_lto_worker::worker::compile(
                            &compiler,
                            Request {
                                options: &opts,
                                modules,
                                skipped: &[],
                                output: &output,
                                optimize: 2,
                                threads: 2,
                                pic: false,
                                cache: (mode == "thin").then_some(cache.as_path()),
                                llvm_args: &[],
                            },
                        )
                        .unwrap()
                    };
                    let first = run(&modules);
                    // Repeated full/ThinLTO calls share this exact LLVM instance:
                    // no leaked compiler graph, reparsed global flags or escaped buffers.
                    assert_eq!(run(&modules), first);
                    assert_eq!(run(&modules), first);
                    let request = encode(&modules);
                    for end in 0..request.len() {
                        assert!(compiler.run(&request[..end], &modules).is_err());
                    }
                    for bits in [32, 255] {
                        let mut malformed = request.clone();
                        *malformed.last_mut().unwrap() = bits;
                        assert!(compiler.run(&malformed, &modules).is_err());
                    }
                    for values in [vec![], vec![7, 7]] {
                        modules[0].resolutions = Resolutions::Ordered(values);
                        assert!(compiler.run(&encode(&modules), &modules).is_err());
                    }
                }
            }
        }
        // Alternate per-request optimization levels within one process.
        {
            use bald_llvm_lto_types::Module;
            use bald_llvm_lto_worker::worker::Options;
            use bald_llvm_lto_worker::worker::Request;
            use bald_llvm_lto_types::Resolutions;
            let compiler =
                bald_llvm_lto_bridge::Compiler::open(&backend.helper, &liblto.version().unwrap()).unwrap();
            let source = directory.path().join("repeated.c");
            let object = source.with_extension("bc");
            std::fs::write(
                &source,
                "int helper(int x){return x+1;} int result(void){return helper(41);}",
            )
            .unwrap();
            assert!(Command::new(&clang)
                .args([
                    "--target=wasm32",
                    "-flto",
                    "-O0",
                    "-Xclang",
                    "-disable-O0-optnone",
                    "-c"
                ])
                .arg(&source)
                .arg("-o")
                .arg(&object)
                .status()
                .unwrap()
                .success());
            let bytes = std::fs::read(&object).unwrap();
            let metadata = reader.read(&bytes).unwrap().unwrap();
            let modules = [Module {
                identifier: "repeated.bc",
                bytes: &bytes,
                resolutions: Resolutions::Ordered(
                    metadata
                        .symbols
                        .iter()
                        .map(|(name, _)| if name.as_ref() == b"result" { 7 } else { 5 })
                        .collect(),
                ),
            }];
            let options = Options::default();
            let compile = |level| {
                worker::compile(
                    &compiler,
                    Request {
                        options: &options,
                        modules: &modules,
                        skipped: &[],
                        output: &object,
                        optimize: level,
                        threads: 2,
                        pic: false,
                        cache: None,
                        llvm_args: &[],
                    },
                )
                .unwrap()
            };
            let optimized = compile(2);
            let unoptimized = compile(0);
            assert_ne!(optimized, unoptimized);
            assert_eq!(compile(2), optimized);
            assert_eq!(compile(0), unoptimized);
        }
        let source = directory.path().join("symbols.c");
        std::fs::write(
            &source,
            r#"
            extern int missing(int);
            extern int optional(int) __attribute__((weak));
            double sine(double x) { return __builtin_sin(x); }
            int common;
            __attribute__((weak)) int weak_data = 3;
            __attribute__((visibility("hidden"))) int hidden = 4;
            __attribute__((visibility("protected"))) int protected_data = 5;
            static int local(int x) { return x + 1; }
            int alias(int) __attribute__((weak,alias("local")));
            __attribute__((used)) static int kept(int x) { return x + 2; }
            __attribute__((constructor)) static void init(void) { common = 7; }
            __attribute__((export_name("answer"))) int result(int x) {
                return alias(x) + missing(x) + (optional ? optional(x) : 0)
                    + common + weak_data + hidden + protected_data;
            }
        "#,
        )
        .unwrap();
        fn fields<Name: AsRef<[u8]>>(
            metadata: &ModuleMetadata<Name>,
        ) -> BTreeMap<Vec<u8>, (u32, bool)> {
            metadata
                .symbols
                .iter()
                .filter(|(_, flags)| flags & 0x3800 != 0x800)
                .map(|(name, flags)| {
                    (
                        name.as_ref().to_vec(),
                        (flags & 0x700, flags & 0x3800 == 0x1000),
                    )
                })
                .collect()
        }
        for width in [32, 64] {
            for mode in ["full", "thin"] {
                for mismatch in [false, true] {
                    let object = directory.path().join("symbols.bc");
                    let mut command = Command::new(&clang);
                    command
                        .args([format!("--target=wasm{width}"), format!("-flto={mode}")])
                        .args(["-O1", "-ffast-math", "-fcommon", "-c"])
                        .arg(&source)
                        .arg("-o")
                        .arg(&object);
                    // The environment override is diagnostic-only and scoped
                    // to the compiler child: exercise LLVM's upgrade fallback.
                    if mismatch {
                        command.env("LLVM_OVERRIDE_PRODUCER", "deliberately-different-producer");
                    }
                    assert!(command.status().unwrap().success());
                    let bytes = std::fs::read(object).unwrap();
                    let old = liblto.metadata(&bytes).unwrap();
                    {
                        let hints = reader.runtime_libcalls(&old.triple, &[&bytes]).unwrap();
                        for required in [
                            "memcpy", "memmove", "memset", "__divti3", "sin", "sinf", "fma",
                        ] {
                            assert!(hints.iter().any(|name| name == required), "{required}");
                        }
                        assert!(!hints.iter().any(|name| name == "cos" || name == "cosf"));
                        assert_eq!(
                            reader
                                .runtime_libcalls(&old.triple, &[&bytes[..8]])
                                .unwrap(),
                            reader.runtime_libcalls(&old.triple, &[]).unwrap(),
                            "unreadable hints retain conservative speculation"
                        );
                    }
                    assert!(!old.worker_symbols_ordered);
                    let new = reader.read(&bytes).unwrap();
                    assert_eq!(new.is_none(), mismatch, "producer routing");
                    if let Some(metadata) = &new {
                        assert!(metadata.worker_symbols_ordered);
                        assert!(metadata
                            .symbols
                            .iter()
                            .all(|(name, _)| matches!(name, Cow::Borrowed(_))));
                    }
                    let new = new
                        .unwrap_or_else(|| liblto.metadata(&bytes).unwrap().map_names(Cow::Owned));
                    assert_eq!(new.triple, old.triple);
                    assert_eq!(
                        fields(&new),
                        fields(&old),
                        "wasm{width} {mode} mismatch={mismatch}"
                    );
                    // Truncation reports an error rather than yielding partial
                    // metadata; the adapter retains no module between calls.
                    assert!(!matches!(reader.read(&bytes[..8]), Ok(Some(_))));
                    assert!(!matches!(
                        reader.read(&bytes[..bytes.len() / 2]),
                        Ok(Some(_))
                    ));
                    let again = reader
                        .read(&bytes)
                        .unwrap()
                        .unwrap_or_else(|| liblto.metadata(&bytes).unwrap().map_names(Cow::Owned));
                    assert_eq!(fields(&again), fields(&old));
                }
            }
        }
    }
}
