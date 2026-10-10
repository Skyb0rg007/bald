//! Determinism: the same inputs link to the same bytes at every worker
//! count, and a relink over whatever the output path already holds (garbage
//! of the same size, larger or smaller, with or without the relink cache)
//! writes exactly what a fresh link writes.
//!
//! The corpus is generated C and C++ linked as ELF (x86-64 natively, and
//! AArch64, RISC-V, Arm, POWER and s390x where the GNU cross compilers are
//! installed), MinGW PE, Wasm and arm64 Mach-O (against a stand-in
//! libSystem). The ELF links cover --gc-sections, --icf=all,
//! -z pack-relative-relocs (also with -z noseparate-code), --build-id,
//! --emit-relocs, --gdb-index, compressed debug sections, -r and a linker
//! script with FILL, LONG and QUAD. A missing toolchain skips its case with a "skipping:" line.
//!
//! `BALD_DETERMINISM_LONG=1` grows the corpus, adds thread counts, and
//! repeats each six times, cycling through --threads, RAYON_NUM_THREADS and
//! --no-fork. Differing outputs and a repro line are kept under
//! `$TMPDIR/bald-determinism/<case>/<variant>/`; `BALD_DETERMINISM_KEEP=1`
//! keeps every case's inputs and outputs too.

mod corpus;
mod harness;

use bald_test_support_macho::macho::{Sdk, have_tools};
use corpus::{Size, compile, driver_link_line, have};
use harness::{Findings, Link, Mode, Threads, check, strings};
use std::path::Path;

/// The case's scratch directory, kept (and named) under
/// `BALD_DETERMINISM_KEEP=1` for a look at what was linked.
fn work_dir() -> tempfile::TempDir {
    let keep = std::env::var_os("BALD_DETERMINISM_KEEP").is_some_and(|v| v != "0");
    let dir = tempfile::Builder::new()
        .prefix("bald-determinism-")
        .disable_cleanup(keep)
        .tempdir()
        .unwrap();
    if keep {
        eprintln!("keeping {}", dir.path().display());
    }
    dir
}

fn size(mode: &Mode) -> Size {
    if mode.long {
        Size {
            units: 64,
            functions: 200,
            cxx_units: 12,
        }
    } else {
        Size {
            units: 10,
            functions: 30,
            cxx_units: 3,
        }
    }
}

/// Links through a GCC driver: `driver args` resolved to bald's own command
/// line with `-###`, each written to `out/<name>`.
fn driver_links(
    dir: &Path,
    driver: &str,
    objects: &[std::path::PathBuf],
    links: &[(&str, &[&str])],
) -> Vec<Link> {
    links
        .iter()
        .map(|(name, flags)| {
            let output = dir.join("out").join(name);
            let map = dir.join("out").join(format!("{name}.map"));
            let mut args: Vec<String> = strings(flags)
                .into_iter()
                .map(|flag| flag.replace("@MAP@", &map.display().to_string()))
                .collect();
            args.extend(strings(objects));
            args.extend(["-o".into(), output.display().to_string()]);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            Link {
                name: (*name).into(),
                dir: dir.to_owned(),
                args: driver_link_line(driver, &args, dir),
                output,
                extra: if flags.iter().any(|f| f.contains("@MAP@")) {
                    vec![map]
                } else {
                    Vec::new()
                },
                threads: Threads::Gnu,
            }
        })
        .collect()
}

fn run_all(links: &[Link], mode: &Mode) {
    let mut findings = Findings::default();
    for link in links {
        check(link, mode, &mut findings);
    }
    findings.check();
}

/// x86-64 ELF, natively: PIE, a shared library, -r, and a linker script.
#[test]
fn elf_x86_64() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || !have("gcc") || !have("g++") {
        eprintln!("skipping: not an x86-64 Linux host with gcc and g++");
        return;
    }
    let mode = Mode::from_env();
    let size = size(&mode);
    let work = work_dir();
    let dir = work.path();
    let sources = corpus::write(&dir.join("src"), size, true, true);
    let objects = compile(
        &sources,
        &["gcc"],
        &["g++"],
        &[
            "-g",
            "-ggnu-pubnames",
            "-O1",
            "-fPIC",
            "-ffunction-sections",
            "-fdata-sections",
        ],
    );
    let mut links = driver_links(
        dir,
        "g++",
        &objects,
        &[
            (
                "pie-gc-icf-relr",
                &[
                    "-pie",
                    "-Wl,--gc-sections,--icf=all,--build-id,-z,pack-relative-relocs",
                ],
            ),
            (
                // RELR whose growth shifts the sections after it unevenly.
                "pie-relr-noseparate-code",
                &["-pie", "-Wl,-z,pack-relative-relocs,-z,noseparate-code"],
            ),
            (
                "pie-gdb-index-zlib",
                &[
                    "-pie",
                    "-Wl,--gdb-index,--compress-debug-sections=zlib,--emit-relocs",
                    "-Wl,-Map=@MAP@",
                ],
            ),
            (
                "shared-zstd",
                &[
                    "-shared",
                    "-Wl,--compress-debug-sections=zstd,--build-id=sha1,--hash-style=both",
                ],
            ),
        ],
    );
    let out = dir.join("out");
    links.push(Link {
        name: "relocatable".into(),
        dir: dir.to_owned(),
        args: [
            vec![
                "-r".into(),
                "-o".into(),
                out.join("relocatable.o").display().to_string(),
            ],
            strings(&objects),
        ]
        .concat(),
        output: out.join("relocatable.o"),
        extra: Vec::new(),
        threads: Threads::Gnu,
    });

    // Freestanding objects under a script that places data by hand.
    let free = corpus::write(&dir.join("free"), size, false, false);
    let free = compile(
        &free,
        &["gcc"],
        &["g++"],
        &[
            "-g",
            "-O1",
            "-DNO_TLS",
            "-fno-pic",
            "-fno-stack-protector",
            "-ffunction-sections",
            "-fdata-sections",
        ],
    );
    let script = dir.join("script.ld");
    std::fs::write(
        &script,
        "ENTRY(det_entry)\nSECTIONS {\n\
         \x20 . = 0x400000 + SIZEOF_HEADERS;\n\
         \x20 .text : { *(.text.det_entry) *(.text .text.*) } =0x90909090\n\
         \x20 .rodata : { *(.rodata .rodata.*) LONG(0xdeadbeef) QUAD(0x0123456789abcdef) BYTE(1) SHORT(2) FILL(0xcc) . = ALIGN(64); }\n\
         \x20 . = ALIGN(0x1000);\n\
         \x20 .data : { *(.data .data.*) FILL(0x5a5a) . += 32; QUAD(ADDR(.text)) }\n\
         \x20 .bss : { *(.bss .bss.* COMMON) }\n}\n",
    )
    .unwrap();
    links.push(Link {
        name: "script-fill-long-quad".into(),
        dir: dir.to_owned(),
        args: [
            vec![
                "-static".into(),
                "-T".into(),
                script.display().to_string(),
                "--gc-sections".into(),
                "--build-id".into(),
                "-o".into(),
                out.join("script").display().to_string(),
            ],
            strings(&free),
        ]
        .concat(),
        output: out.join("script"),
        extra: Vec::new(),
        threads: Threads::Gnu,
    });
    run_all(&links, &mode);
}

/// A PIE for a GNU cross target, linked as its compiler driver links.
fn elf_cross(prefix: &str, extra: &[&str]) {
    let (gcc, gxx) = (format!("{prefix}gcc"), format!("{prefix}g++"));
    if !have(&gcc) || !have(&gxx) {
        eprintln!("skipping: {gcc} or {gxx} not installed");
        return;
    }
    let mode = Mode::from_env();
    let work = work_dir();
    let dir = work.path();
    let sources = corpus::write(&dir.join("src"), size(&mode), true, true);
    let objects = compile(
        &sources,
        &[&gcc],
        &[&gxx],
        &[
            "-g",
            "-O1",
            "-fPIC",
            "-ffunction-sections",
            "-fdata-sections",
        ],
    );
    let flags = [&["-pie", "-Wl,--gc-sections,--build-id"][..], extra].concat();
    let name = format!("{prefix}pie");
    let links = driver_links(dir, &gxx, &objects, &[(&name, &flags)]);
    run_all(&links, &mode);
}

#[test]
fn elf_aarch64() {
    elf_cross(
        "aarch64-linux-gnu-",
        &["-Wl,--icf=all,-z,pack-relative-relocs"],
    );
}

#[test]
fn elf_riscv64() {
    elf_cross(
        "riscv64-linux-gnu-",
        &["-Wl,--compress-debug-sections=zlib,-z,pack-relative-relocs,-z,noseparate-code"],
    );
}

#[test]
fn elf_arm() {
    elf_cross("arm-linux-gnueabihf-", &["-Wl,--icf=all"]);
}

#[test]
fn elf_ppc64le() {
    elf_cross("powerpc64le-linux-gnu-", &["-Wl,--emit-relocs"]);
}

#[test]
fn elf_s390x() {
    elf_cross("s390x-linux-gnu-", &["-Wl,--compress-debug-sections=zstd"]);
}

/// MinGW: a C++ executable and a DLL with its import library.
#[test]
fn pe_mingw() {
    let (gcc, gxx) = ("x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-g++");
    if !have(gcc) || !have(gxx) {
        eprintln!("skipping: {gcc} or {gxx} not installed");
        return;
    }
    let mode = Mode::from_env();
    let work = work_dir();
    let dir = work.path();
    let sources = corpus::write(&dir.join("src"), size(&mode), true, true);
    let objects = compile(
        &sources,
        &[gcc],
        &[gxx],
        &["-g", "-O1", "-ffunction-sections", "-fdata-sections"],
    );
    let implib = dir.join("out/libdet.dll.a");
    let implib_flag = format!("-Wl,--out-implib,{}", implib.display());
    let mut links = driver_links(
        dir,
        gxx,
        &objects,
        &[
            ("app.exe", &["-Wl,--gc-sections"]),
            ("det.dll", &["-shared", &implib_flag]),
        ],
    );
    links[1].extra.push(implib);
    run_all(&links, &mode);
}

/// Wasm: a freestanding module exporting `det_entry`.
#[test]
fn wasm32() {
    let probe = std::process::Command::new("clang")
        .args(["--target=wasm32", "-x", "c", "-c", "-", "-o", "/dev/null"])
        .stdin(std::process::Stdio::null())
        .output();
    if !probe.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang cannot target wasm32");
        return;
    }
    let mode = Mode::from_env();
    let work = work_dir();
    let dir = work.path();
    let sources = corpus::write(&dir.join("src"), size(&mode), false, false);
    let objects = compile(
        &sources,
        &["clang", "--target=wasm32"],
        &["clang++", "--target=wasm32"],
        &[
            "-g",
            "-O1",
            "-DNO_TLS",
            "-ffunction-sections",
            "-fdata-sections",
        ],
    );
    let output = dir.join("out/det.wasm");
    let links = [Link {
        name: "wasm".into(),
        dir: dir.to_owned(),
        args: [
            strings(&[
                "--wasm",
                "--no-entry",
                "--export=det_entry",
                "--gc-sections",
                "-o",
            ]),
            vec![output.display().to_string()],
            strings(&objects),
        ]
        .concat(),
        output,
        extra: Vec::new(),
        threads: Threads::Gnu,
    }];
    run_all(&links, &mode);
}

/// arm64 Mach-O: an executable and a dylib against the SDK, or a stand-in.
#[test]
fn macho_arm64() {
    if !have_tools() {
        eprintln!("skipping: arm64 Mach-O toolchain unavailable");
        return;
    }
    let mode = Mode::from_env();
    let work = work_dir();
    let dir = work.path();
    let sources = corpus::write(&dir.join("src"), size(&mode), true, false);
    let target = "--target=arm64-apple-macos11";
    let objects = compile(
        &sources,
        &["clang", target],
        &["clang++", target],
        &["-g", "-O1"],
    );
    let sdk = Sdk::or_stand_in();
    let base = [
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
        "-syslibroot",
        &sdk.path,
        "-lSystem",
    ];
    let out = dir.join("out");
    let link = |name: &str, flags: &[&str]| Link {
        name: name.into(),
        dir: dir.to_owned(),
        args: [
            strings(&base),
            strings(flags),
            vec!["-o".into(), out.join(name).display().to_string()],
            strings(&objects),
        ]
        .concat(),
        output: out.join(name),
        extra: Vec::new(),
        threads: Threads::Ld64,
    };
    let links = [
        link("app", &["-dead_strip"]),
        link(
            "libdet.dylib",
            &["-dylib", "-install_name", "@rpath/libdet.dylib"],
        ),
    ];
    run_all(&links, &mode);
}
