use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

use bald_llvm_lto::Session;
use bald_llvm_lto_adapter::adapter::{self, Backend, Options, Request};
use bald_llvm_lto_bridge::Compiler;
use bald_llvm_lto_types::{Module, ModuleMetadata, Resolutions};
use bald_llvm_wasm_metadata::wasm_metadata::Reader;
use bald_test_support_lto::audit::Toolchain;

/// Runs `clang <args> <source> -o <output>` and requires success.
fn clang<S: AsRef<OsStr>>(
    clang: &OsStr,
    args: impl IntoIterator<Item = S>,
    source: &Path,
    output: &Path,
) {
    assert!(Command::new(clang)
        .args(args)
        .arg(source)
        .arg("-o")
        .arg(output)
        .status()
        .unwrap()
        .success());
}

/// A two-thread, non-PIC adapter request with no skipped modules or LLVM args.
fn request<'a>(
    options: &'a Options,
    modules: &'a [Module<'a>],
    output: &'a Path,
    optimize: u8,
    cache: Option<&'a Path>,
) -> Request<'a> {
    Request {
        options,
        modules,
        skipped: &[],
        output,
        optimize,
        threads: 2,
        pic: false,
        cache,
        llvm_args: &[],
    }
}

fn file_name_starts_with(path: &Path, prefix: &str) -> bool {
    path.file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with(prefix)
}

/// `llvmcache-*` objects and their modification times under `cache`.
fn cache_objects(cache: &Path) -> Vec<(std::path::PathBuf, std::time::SystemTime)> {
    let mut objects = Vec::new();
    if cache.is_dir() {
        for namespace in fs::read_dir(cache).unwrap() {
            let namespace = namespace.unwrap().path();
            assert!(namespace.is_dir());
            assert!(file_name_starts_with(&namespace, "bald-"));
            for entry in fs::read_dir(namespace).unwrap() {
                let path = entry.unwrap().path();
                if file_name_starts_with(&path, "llvmcache-") {
                    let modified = fs::metadata(&path).unwrap().modified().unwrap();
                    objects.push((path, modified));
                }
            }
        }
    }
    objects.sort();
    objects
}

fn fields<Name: AsRef<[u8]>>(metadata: &ModuleMetadata<Name>) -> BTreeMap<Vec<u8>, (u32, bool)> {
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

#[test]
fn resolution_fields_match_liblto_reader() {
    let (library, helper, clang_path) =
        if let Some(directory) = std::env::var_os("BALD_TEST_WASM_METADATA_BACKEND") {
            let backend = Backend::discover(Some(Path::new(&directory)), false)
                .unwrap()
                .unwrap();
            let clang = std::env::var_os("BALD_TEST_CLANG").expect("matching Clang required");
            (backend.library, backend.helper, clang)
        } else {
            let Some(toolchain) = Toolchain::discover() else {
                return;
            };
            (
                toolchain.library,
                toolchain.helper,
                toolchain.clang.into_os_string(),
            )
        };
    let liblto = Session::open(&library).unwrap();
    let reader = Reader::open(&helper, liblto.runtime()).unwrap();
    for triple in [
        b"wasm32-unknown-emscripten".as_slice(),
        b"wasm64-unknown-emscripten",
    ] {
        let symbols = reader.runtime_libcalls(triple, &[]).unwrap();
        assert!(symbols.iter().any(|name| name == "memcpy"));
        assert!(symbols.iter().any(|name| name == "__divti3"));
        assert!(symbols.iter().all(|name| !name.is_empty()));
    }
    let directory = tempfile::tempdir().unwrap();
    // Constrained floating-point operations disable speculative filtering.
    let constrained = directory.path().join("constrained.ll");
    fs::write(&constrained, r#"
        target triple = "wasm32-unknown-emscripten"
        declare double @llvm.experimental.constrained.fadd.f64(double, double, metadata, metadata)
        define double @strict_add(double %x, double %y) {
            %r = call double @llvm.experimental.constrained.fadd.f64(double %x, double %y, metadata !"round.dynamic", metadata !"fpexcept.strict")
            ret double %r
        }
    "#).unwrap();
    let constrained_bc = constrained.with_extension("bc");
    clang(
        &clang_path,
        ["--target=wasm32", "-emit-llvm", "-c"],
        &constrained,
        &constrained_bc,
    );
    let constrained_bytes = fs::read(&constrained_bc).unwrap();
    assert_eq!(
        reader
            .runtime_libcalls(b"wasm32-unknown-emscripten", &[&constrained_bytes])
            .unwrap(),
        reader
            .runtime_libcalls(b"wasm32-unknown-emscripten", &[])
            .unwrap()
    );
    {
        let compiler = Compiler::open(&helper, liblto.runtime()).unwrap();
        let encode = |modules: &[Module<'_>]| {
            let records: Vec<_> = modules
                .iter()
                .map(|m| bald_lto_request::Module {
                    identifier: Cow::Borrowed(m.identifier),
                    symbols: &m.resolutions,
                })
                .collect();
            bald_lto_request::encode(
                &bald_lto_request::Config {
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
        fs::write(&source, "int result(void) { return 42; }").unwrap();
        let output = directory.path().join("configured.wasm");
        for width in [32, 64] {
            for mode in ["full", "thin"] {
                clang(
                    &clang_path,
                    [
                        format!("--target=wasm{width}"),
                        format!("-flto={mode}"),
                        "-O2".into(),
                        "-c".into(),
                    ],
                    &source,
                    &object,
                );
                let bytes = fs::read(&object).unwrap();
                let metadata = reader.read(&bytes).unwrap().unwrap();
                let mut modules = [Module {
                    identifier: "configured.o",
                    bytes: &bytes,
                    resolutions: Resolutions::Ordered(vec![7; metadata.symbols.len()]),
                }];
                let opts = Options::default();
                let cache = directory.path().join(format!("cache-{width}-{mode}"));
                let cache_dir = (mode == "thin").then_some(cache.as_path());
                let run = |modules: &[Module<'_>]| {
                    adapter::compile(&compiler, request(&opts, modules, &output, 2, cache_dir))
                        .unwrap()
                };
                let first = run(&modules);
                let initial_cache = cache_objects(&cache);

                // Repeated full/ThinLTO calls share this exact LLVM instance:
                // no leaked compiler graph, reparsed global flags or escaped buffers.
                assert_eq!(run(&modules), first);
                assert_eq!(run(&modules), first);
                if mode == "thin" {
                    assert!(!initial_cache.is_empty(), "missing ThinLTO cache objects");
                    assert_eq!(
                        initial_cache,
                        cache_objects(&cache),
                        "warm compilation rewrote cache objects"
                    );
                    let list = directory.path().join(format!("linked-{width}.txt"));
                    let identifier = object.to_str().unwrap().to_owned();
                    let index_modules = [Module {
                        identifier: &identifier,
                        bytes: &bytes,
                        resolutions: Resolutions::Ordered(vec![7; metadata.symbols.len()]),
                    }];
                    let options = Options {
                        index_only: true,
                        linked_objects: Some(list.clone()),
                        ..Default::default()
                    };
                    let index_run = |options: &Options| {
                        adapter::compile(
                            &compiler,
                            request(options, &index_modules, &output, 2, None),
                        )
                    };
                    assert!(index_run(&options).unwrap().is_empty());
                    assert_eq!(
                        fs::read(&list).unwrap(),
                        format!("{identifier}\n").as_bytes()
                    );
                    let invalid = Options {
                        linked_objects: Some(directory.path().to_owned()),
                        ..options
                    };
                    assert!(index_run(&invalid).is_err());
                }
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
        let compiler = Compiler::open(&helper, liblto.runtime()).unwrap();
        let source = directory.path().join("repeated.c");
        let object = source.with_extension("bc");
        fs::write(
            &source,
            "int helper(int x){return x+1;} int result(void){return helper(41);}",
        )
        .unwrap();
        clang(
            &clang_path,
            [
                "--target=wasm32",
                "-flto",
                "-O0",
                "-Xclang",
                "-disable-O0-optnone",
                "-c",
            ],
            &source,
            &object,
        );
        let bytes = fs::read(&object).unwrap();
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
            adapter::compile(&compiler, request(&options, &modules, &object, level, None)).unwrap()
        };
        let optimized = compile(2);
        let unoptimized = compile(0);
        assert_ne!(optimized, unoptimized);
        assert_eq!(compile(2), optimized);
        assert_eq!(compile(0), unoptimized);
    }
    let source = directory.path().join("symbols.c");
    fs::write(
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
    for width in [32, 64] {
        for mode in ["full", "thin"] {
            for mismatch in [false, true] {
                let object = directory.path().join("symbols.bc");
                let mut command = Command::new(&clang_path);
                command
                    .args([format!("--target=wasm{width}"), format!("-flto={mode}")])
                    .args(["-O1", "-ffast-math", "-fcommon", "-c"])
                    .arg(&source)
                    .arg("-o")
                    .arg(&object);
                // The override is scoped to the compiler child and exercises
                // LLVM's producer-mismatch upgrade fallback.
                if mismatch {
                    command.env("LLVM_OVERRIDE_PRODUCER", "deliberately-different-producer");
                }
                assert!(command.status().unwrap().success());
                let bytes = fs::read(object).unwrap();
                let old = liblto.metadata(&bytes).unwrap();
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
                assert!(!old.adapter_symbols_ordered);
                let new = reader.read(&bytes).unwrap();
                assert_eq!(new.is_none(), mismatch, "producer routing");
                // The Rust block reader handles wrappers and concatenation.
                let mut wrapped = Vec::new();
                for word in [0x0b17c0deu32, 0, 20, bytes.len() as u32, 0] {
                    wrapped.extend_from_slice(&word.to_le_bytes());
                }
                wrapped.extend_from_slice(&bytes);
                wrapped.extend_from_slice(&[0xff; 16]);
                let wrapped_metadata = reader.read(&wrapped).unwrap();
                assert_eq!(wrapped_metadata.is_none(), mismatch);
                if let (Some(raw), Some(wrapped)) = (&new, wrapped_metadata) {
                    assert_eq!(fields(raw), fields(&wrapped));
                }
                let mut concatenated = bytes.clone();
                concatenated.extend_from_slice(&bytes[4..]);
                assert!(reader.read(&concatenated).unwrap().is_none());

                if let Some(metadata) = &new {
                    assert!(metadata.adapter_symbols_ordered);
                    assert!(metadata
                        .symbols
                        .iter()
                        .all(|(name, _)| matches!(name, Cow::Borrowed(_))));
                }
                let new =
                    new.unwrap_or_else(|| liblto.metadata(&bytes).unwrap().map_names(Cow::Owned));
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
