//! LLD's rewrite of a merged RISC-V `Tag_RISCV_arch` attribute.
//!
//! ld.lld rebuilds the output architecture string with LLVM's
//! `RISCVISAInfo::createFromExtMap`, which adds every extension the merged
//! ones imply (`a` -> `zaamo`, `zalrsc`; `c` -> `zca`; `f` -> `zicsr`, ...)
//! and every combination they complete (`zba`+`zbb`+`zbs` -> `b`). GNU ld
//! writes the merged extensions alone. The table is LLVM 23's, generated
//! from `RISCVFeatures.td` (the `Implies` lists that name extensions), the
//! source of LLVM's `ImpliedExts`; it changes only with the reference LLD.

use std::collections::BTreeMap;

/// An extension's version, `major`p`minor`.
pub type Version = (u64, u64);

/// Every extension LLVM 23 knows, sorted by name: its default version (the
/// one an implication adds) and the extensions it implies.
const EXTENSIONS: &[(&str, u64, u64, &[&str])] = &[
    ("a", 2, 1, &["zaamo", "zalrsc"]),
    ("b", 1, 0, &["zba", "zbb", "zbs"]),
    ("c", 2, 0, &["zca"]),
    ("d", 2, 2, &["f"]),
    ("e", 2, 0, &[]),
    ("f", 2, 2, &["zicsr"]),
    ("h", 1, 0, &[]),
    ("i", 2, 1, &[]),
    ("m", 2, 0, &["zmmul"]),
    ("p", 0, 21, &["zmmul", "zba", "zbb", "zicsr"]),
    ("q", 2, 2, &["d"]),
    ("sdext", 1, 0, &[]),
    ("sdtrig", 1, 0, &[]),
    (
        "sha",
        1,
        0,
        &[
            "h",
            "ssstateen",
            "shcounterenw",
            "shvstvala",
            "shtvala",
            "shvstvecd",
            "shvsatpa",
            "shgatpa",
        ],
    ),
    ("shcounterenw", 1, 0, &[]),
    ("shgatpa", 1, 0, &[]),
    ("shlcofideleg", 1, 0, &[]),
    ("shtvala", 1, 0, &[]),
    ("shvsatpa", 1, 0, &[]),
    ("shvstvala", 1, 0, &[]),
    ("shvstvecd", 1, 0, &[]),
    ("smaia", 1, 0, &[]),
    ("smcdeleg", 1, 0, &[]),
    ("smcntrpmf", 1, 0, &[]),
    ("smcsrind", 1, 0, &[]),
    ("smctr", 1, 0, &["sscsrind"]),
    ("smdbltrp", 1, 0, &["zicsr"]),
    ("smepmp", 1, 0, &[]),
    ("smmpm", 1, 0, &[]),
    ("smnpm", 1, 0, &[]),
    ("smpmpmt", 0, 6, &[]),
    ("smrnmi", 1, 0, &[]),
    ("smstateen", 1, 0, &[]),
    ("ssaia", 1, 0, &[]),
    ("ssccfg", 1, 0, &[]),
    ("ssccptr", 1, 0, &[]),
    ("sscofpmf", 1, 0, &[]),
    ("sscounterenw", 1, 0, &[]),
    ("sscsrind", 1, 0, &[]),
    ("ssctr", 1, 0, &["sscsrind"]),
    ("ssdbltrp", 1, 0, &["zicsr"]),
    ("ssnpm", 1, 0, &[]),
    ("sspm", 1, 0, &[]),
    ("ssqosid", 1, 0, &[]),
    ("ssstateen", 1, 0, &[]),
    ("ssstrict", 1, 0, &[]),
    ("sstc", 1, 0, &[]),
    ("sstvala", 1, 0, &[]),
    ("sstvecd", 1, 0, &[]),
    ("ssu64xl", 1, 0, &[]),
    ("supm", 1, 0, &[]),
    ("svade", 1, 0, &[]),
    ("svadu", 1, 0, &[]),
    ("svbare", 1, 0, &[]),
    ("svinval", 1, 0, &[]),
    ("svnapot", 1, 0, &[]),
    ("svpbmt", 1, 0, &[]),
    ("svrsw60t59b", 1, 0, &[]),
    ("svukte", 0, 3, &[]),
    ("svvptc", 1, 0, &[]),
    ("v", 1, 0, &["zvl128b", "zve64d"]),
    ("xaifet", 1, 0, &["f"]),
    ("xandesbfhcvt", 5, 0, &["f"]),
    ("xandesperf", 5, 0, &[]),
    ("xandesvbfhcvt", 5, 0, &["zve32f"]),
    ("xandesvdot", 5, 0, &["zve32x"]),
    ("xandesvpackfph", 5, 0, &["f"]),
    ("xandesvsinth", 5, 0, &["zve32x"]),
    ("xandesvsintload", 5, 0, &["zve32x"]),
    ("xcheriot", 1, 0, &["zca", "e", "m"]),
    ("xcvalu", 1, 0, &[]),
    ("xcvbi", 1, 0, &[]),
    ("xcvbitmanip", 1, 0, &[]),
    ("xcvelw", 1, 0, &[]),
    ("xcvmac", 1, 0, &[]),
    ("xcvmem", 1, 0, &[]),
    ("xcvsimd", 1, 0, &[]),
    ("xmipscbop", 1, 0, &[]),
    ("xmipscmov", 1, 0, &[]),
    ("xmipsexectl", 1, 0, &[]),
    ("xmipslsp", 1, 0, &[]),
    ("xqccmp", 0, 3, &["zca"]),
    ("xqccmt", 0, 1, &["zca", "zicsr"]),
    (
        "xqci",
        0,
        13,
        &[
            "xqcia", "xqciac", "xqcibi", "xqcibm", "xqcicli", "xqcicm", "xqcics", "xqcicsr",
            "xqciint", "xqciio", "xqcilb", "xqcili", "xqcilia", "xqcilo", "xqcilsm", "xqcisim",
            "xqcisls", "xqcisync",
        ],
    ),
    ("xqcia", 0, 7, &[]),
    ("xqciac", 0, 3, &["zca"]),
    ("xqcibi", 0, 2, &["zca"]),
    ("xqcibm", 0, 8, &["zca"]),
    ("xqcicli", 0, 3, &[]),
    ("xqcicm", 0, 2, &["zca"]),
    ("xqcics", 0, 2, &[]),
    ("xqcicsr", 0, 4, &[]),
    ("xqciint", 0, 10, &["zca"]),
    ("xqciio", 0, 1, &[]),
    ("xqcilb", 0, 2, &["zca"]),
    ("xqcili", 0, 2, &["zca"]),
    ("xqcilia", 0, 2, &["zca"]),
    ("xqcilo", 0, 3, &["zca"]),
    ("xqcilsm", 0, 6, &[]),
    ("xqcisim", 0, 2, &["zca"]),
    ("xqcisls", 0, 2, &[]),
    ("xqcisync", 0, 3, &["zca"]),
    ("xsfcease", 1, 0, &[]),
    ("xsfmclic", 0, 1, &[]),
    ("xsfmm128t", 0, 6, &["xsfmmbase", "zvl512b"]),
    ("xsfmm16t", 0, 6, &["xsfmmbase", "zvl64b"]),
    (
        "xsfmm32a",
        0,
        6,
        &["xsfmm32a8i", "xsfmm32a16f", "xsfmm32a32f"],
    ),
    ("xsfmm32a16f", 0, 6, &["xsfmmbase", "zve32f"]),
    ("xsfmm32a32f", 0, 6, &["xsfmmbase", "zve32f"]),
    ("xsfmm32a8f", 0, 6, &["xsfmmbase", "zve32f"]),
    ("xsfmm32a8i", 0, 6, &["xsfmmbase"]),
    ("xsfmm32t", 0, 6, &["xsfmmbase", "zvl128b"]),
    ("xsfmm64a64f", 0, 6, &["xsfmmbase", "zve64d"]),
    ("xsfmm64t", 0, 6, &["xsfmmbase", "zvl256b"]),
    ("xsfmmbase", 0, 6, &["zve32x"]),
    ("xsfsclic", 0, 1, &[]),
    ("xsfvcp", 1, 0, &["zve32x"]),
    ("xsfvfbfexp16e", 0, 5, &[]),
    ("xsfvfexp16e", 0, 5, &["zvfh"]),
    ("xsfvfexp32e", 0, 5, &["zve32f"]),
    ("xsfvfexpa", 0, 2, &["zve32f"]),
    ("xsfvfexpa64e", 0, 2, &["xsfvfexpa", "zve64d"]),
    ("xsfvfnrclipxfqf", 1, 0, &["zve32f"]),
    ("xsfvfwmaccqqq", 1, 0, &["zvfbfmin", "zvl128b"]),
    ("xsfvqmaccdod", 1, 0, &["zve32x", "zvl128b"]),
    ("xsfvqmaccqoq", 1, 0, &["zve32x", "zvl256b"]),
    ("xsifivecdiscarddlone", 1, 0, &[]),
    ("xsifivecflushdlone", 1, 0, &[]),
    ("xsmtvdot", 1, 0, &["zve32f"]),
    ("xsmtvdotii", 1, 0, &["zve32f"]),
    ("xtheadba", 1, 0, &[]),
    ("xtheadbb", 1, 0, &[]),
    ("xtheadbs", 1, 0, &[]),
    ("xtheadcmo", 1, 0, &[]),
    ("xtheadcondmov", 1, 0, &[]),
    ("xtheadfmemidx", 1, 0, &[]),
    ("xtheadmac", 1, 0, &[]),
    ("xtheadmemidx", 1, 0, &[]),
    ("xtheadmempair", 1, 0, &[]),
    ("xtheadsync", 1, 0, &[]),
    ("xtheadvdot", 1, 0, &["v"]),
    ("xventanacondops", 1, 0, &[]),
    ("xwchc", 2, 2, &["zca"]),
    ("y", 0, 98, &[]),
    ("za128rs", 1, 0, &[]),
    ("za64rs", 1, 0, &[]),
    ("zaamo", 1, 0, &[]),
    ("zabha", 1, 0, &["zaamo"]),
    ("zacas", 1, 0, &["zaamo"]),
    ("zalasr", 1, 0, &[]),
    ("zalrsc", 1, 0, &[]),
    ("zama16b", 1, 0, &[]),
    ("zawrs", 1, 0, &[]),
    ("zba", 1, 0, &[]),
    ("zbb", 1, 0, &[]),
    ("zbc", 1, 0, &["zbkc"]),
    ("zbkb", 1, 0, &[]),
    ("zbkc", 1, 0, &[]),
    ("zbkx", 1, 0, &[]),
    ("zbs", 1, 0, &[]),
    ("zca", 1, 0, &[]),
    ("zcb", 1, 0, &["zca"]),
    ("zcd", 1, 0, &["d", "zca"]),
    ("zce", 1, 0, &["zca", "zcb", "zcmp", "zcmt"]),
    ("zcf", 1, 0, &["f", "zca"]),
    ("zclsd", 1, 0, &["zilsd", "zca"]),
    ("zcmop", 1, 0, &["zca"]),
    ("zcmp", 1, 0, &["zca"]),
    ("zcmt", 1, 0, &["zca", "zicsr"]),
    ("zdinx", 1, 0, &["zfinx"]),
    ("zfa", 1, 0, &["f"]),
    ("zfbfmin", 1, 0, &["f"]),
    ("zfh", 1, 0, &["zfhmin"]),
    ("zfhmin", 1, 0, &["f"]),
    ("zfinx", 1, 0, &["zicsr"]),
    ("zhinx", 1, 0, &["zhinxmin"]),
    ("zhinxmin", 1, 0, &["zfinx"]),
    ("zibi", 0, 1, &[]),
    ("zic64b", 1, 0, &[]),
    ("zicbom", 1, 0, &[]),
    ("zicbop", 1, 0, &[]),
    ("zicboz", 1, 0, &[]),
    ("ziccamoa", 1, 0, &[]),
    ("ziccamoc", 1, 0, &[]),
    ("ziccid", 1, 0, &["ziccif"]),
    ("ziccif", 1, 0, &[]),
    ("zicclsm", 1, 0, &[]),
    ("ziccrse", 1, 0, &[]),
    ("zicfilp", 1, 0, &["zicsr"]),
    ("zicfiss", 1, 0, &["zicsr", "zimop"]),
    ("zicntr", 2, 0, &["zicsr"]),
    ("zicond", 1, 0, &[]),
    ("zicsr", 2, 0, &[]),
    ("zifencei", 2, 0, &[]),
    ("zihintntl", 1, 0, &[]),
    ("zihintpause", 2, 0, &[]),
    ("zihpm", 2, 0, &["zicsr"]),
    ("zilsd", 1, 0, &[]),
    ("zimop", 1, 0, &[]),
    ("zk", 1, 0, &["zkn", "zkr", "zkt"]),
    (
        "zkn",
        1,
        0,
        &["zbkb", "zbkc", "zbkx", "zkne", "zknd", "zknh"],
    ),
    ("zknd", 1, 0, &[]),
    ("zkne", 1, 0, &[]),
    ("zknh", 1, 0, &[]),
    ("zkr", 1, 0, &[]),
    ("zks", 1, 0, &["zbkb", "zbkc", "zbkx", "zksed", "zksh"]),
    ("zksed", 1, 0, &[]),
    ("zksh", 1, 0, &[]),
    ("zkt", 1, 0, &[]),
    ("zmmul", 1, 0, &[]),
    ("ztso", 1, 0, &[]),
    ("zvabd", 0, 7, &[]),
    ("zvbb", 1, 0, &["zvkb"]),
    ("zvbc", 1, 0, &["zve64x"]),
    ("zvbc32e", 0, 7, &["zve32x"]),
    ("zvdot4a8i", 0, 1, &["zve32x"]),
    ("zve32f", 1, 0, &["zve32x", "f"]),
    ("zve32x", 1, 0, &["zicsr", "zvl32b"]),
    ("zve64d", 1, 0, &["zve64f", "d"]),
    ("zve64f", 1, 0, &["zve32f", "zve64x"]),
    ("zve64x", 1, 0, &["zve32x", "zvl64b"]),
    ("zvfbdota32f", 0, 2, &["zve32f"]),
    ("zvfbfa", 0, 1, &["zve32f", "zfbfmin"]),
    ("zvfbfmin", 1, 0, &["zve32f"]),
    ("zvfbfwma", 1, 0, &["zvfbfmin", "zfbfmin"]),
    ("zvfh", 1, 0, &["zvfhmin", "zfhmin"]),
    ("zvfhmin", 1, 0, &["zve32f"]),
    ("zvfofp8min", 0, 2, &["zve32f"]),
    ("zvfqwbdota8f", 0, 2, &["zve32f"]),
    ("zvfqwdota8f", 0, 2, &["zve32f"]),
    ("zvfwbdota16bf", 0, 2, &["zve32f"]),
    ("zvfwdota16bf", 0, 2, &["zve32f"]),
    ("zvkb", 1, 0, &["zve32x"]),
    ("zvkg", 1, 0, &["zve32x"]),
    ("zvkgs", 0, 7, &["zvkg"]),
    ("zvkn", 1, 0, &["zvkned", "zvknhb", "zvkb", "zvkt"]),
    ("zvknc", 1, 0, &["zvkn", "zvbc"]),
    ("zvkned", 1, 0, &["zve32x"]),
    ("zvkng", 1, 0, &["zvkn", "zvkg"]),
    ("zvknha", 1, 0, &["zve32x"]),
    ("zvknhb", 1, 0, &["zve64x", "zvknha"]),
    ("zvks", 1, 0, &["zvksed", "zvksh", "zvkb", "zvkt"]),
    ("zvksc", 1, 0, &["zvks", "zvbc"]),
    ("zvksed", 1, 0, &["zve32x"]),
    ("zvksg", 1, 0, &["zvks", "zvkg"]),
    ("zvksh", 1, 0, &["zve32x"]),
    ("zvkt", 1, 0, &[]),
    ("zvl1024b", 1, 0, &["zvl512b"]),
    ("zvl128b", 1, 0, &["zvl64b"]),
    ("zvl16384b", 1, 0, &["zvl8192b"]),
    ("zvl2048b", 1, 0, &["zvl1024b"]),
    ("zvl256b", 1, 0, &["zvl128b"]),
    ("zvl32768b", 1, 0, &["zvl16384b"]),
    ("zvl32b", 1, 0, &[]),
    ("zvl4096b", 1, 0, &["zvl2048b"]),
    ("zvl512b", 1, 0, &["zvl256b"]),
    ("zvl64b", 1, 0, &["zvl32b"]),
    ("zvl65536b", 1, 0, &["zvl32768b"]),
    ("zvl8192b", 1, 0, &["zvl4096b"]),
    ("zvqwbdota16i", 0, 2, &["zve64x"]),
    ("zvqwbdota8i", 0, 2, &["zve32x"]),
    ("zvqwdota16i", 0, 2, &["zve64x"]),
    ("zvqwdota8i", 0, 2, &["zve32x"]),
    ("zvvfmm", 0, 1, &["zve32f"]),
    ("zvvmm", 0, 1, &["zve32x"]),
    ("zvvmtls", 0, 1, &["zve32x"]),
    ("zvvmttls", 0, 1, &["zve32x"]),
    ("zvzip", 0, 1, &["zve32x"]),
];

/// Extensions LLVM adds once everything they imply is present.
const COMBINATIONS: [&str; 13] = [
    "a", "b", "zk", "zkn", "zks", "zvkn", "zvknc", "zvkng", "zvks", "zvksc", "zvksg", "xqci",
    "xsfmm32a",
];

fn entry(name: &str) -> Option<&'static (&'static str, u64, u64, &'static [&'static str])> {
    EXTENSIONS
        .binary_search_by(|entry| entry.0.cmp(name))
        .ok()
        .map(|at| &EXTENSIONS[at])
}

fn implied(name: &str) -> &'static [&'static str] {
    entry(name).map_or(&[], |entry| entry.3)
}

fn add_default(exts: &mut BTreeMap<String, Version>, name: &str) {
    let version = entry(name).map_or((1, 0), |entry| (entry.1, entry.2));
    exts.insert(name.to_owned(), version);
}

/// Adds what LLVM's `updateImplication` and `updateCombination` add to the
/// merged extensions of an `xlen`-bit link. `exts` includes the base (`i` or
/// `e`) and keeps the versions it already has: an implied extension already
/// present is not touched. Unknown extensions imply nothing.
pub fn apply_lld_implications(xlen: u32, exts: &mut BTreeMap<String, Version>) {
    let mut work: Vec<String> = exts.keys().cloned().collect();
    while let Some(name) = work.pop() {
        for &implied in implied(&name) {
            if !exts.contains_key(implied) {
                add_default(exts, implied);
                work.push(implied.to_owned());
            }
        }
    }
    let has = |exts: &BTreeMap<String, Version>, name: &str| exts.contains_key(name);
    let rv32 = xlen == 32;
    if has(exts, "c") && has(exts, "d") && !has(exts, "zcd") && (rv32 || !has(exts, "y")) {
        add_default(exts, "zcd");
    }
    if rv32 && has(exts, "c") && has(exts, "f") && !has(exts, "zcf") && !has(exts, "y") {
        add_default(exts, "zcf");
    }
    if rv32 && has(exts, "zce") && has(exts, "f") && !has(exts, "zcf") && !has(exts, "y") {
        add_default(exts, "zcf");
    }
    // MISA.C: Zca alone, or with Zcf (RV32 with F) and Zcd (with D).
    if has(exts, "zca") && !has(exts, "c") {
        let y = has(exts, "y");
        let (d, zcf, zcd) = (has(exts, "d"), has(exts, "zcf"), has(exts, "zcd"));
        let add_c = if !rv32 {
            !d || y || zcd
        } else if d {
            zcd && (y || zcf)
        } else {
            !has(exts, "f") || y || zcf
        };
        if add_c {
            add_default(exts, "c");
        }
    }
    if !has(exts, "zce") && ["zca", "zcb", "zcmp", "zcmt"].iter().all(|n| has(exts, n)) {
        let add_zce = if rv32 {
            !has(exts, "f") || has(exts, "zcf") || has(exts, "y")
        } else {
            !has(exts, "y")
        };
        if add_zce {
            add_default(exts, "zce");
        }
    }
    match (has(exts, "e"), has(exts, "i")) {
        (false, false) => add_default(exts, "i"),
        (true, true) => {
            exts.remove("i");
        }
        (true, false) | (false, true) => {}
    }
    let mut changed = true;
    while changed {
        changed = false;
        for combined in COMBINATIONS {
            if !has(exts, combined) && implied(combined).iter().all(|n| has(exts, n)) {
                add_default(exts, combined);
                changed = true;
            }
        }
    }
}

/// LLVM's `checkDependency`, which ld.lld runs on the expanded extensions
/// and reports as a link error: the combinations no hart can implement.
pub fn check_lld_dependencies(xlen: u32, exts: &BTreeMap<String, Version>) -> Result<(), String> {
    const ZCD_OVERLAPS: [&str; 6] = ["zcmt", "zcmp", "xqccmp", "xqccmt", "xqciac", "xqcicm"];
    const RV32_ONLY: [&str; 23] = [
        "zcf", "zclsd", "zilsd", "xwchc", "xqci", "xqcia", "xqciac", "xqcibi", "xqcibm", "xqcicli",
        "xqcicm", "xqcics", "xqcicsr", "xqciint", "xqciio", "xqcilb", "xqcili", "xqcilia",
        "xqcilo", "xqcilsm", "xqcisim", "xqcisls", "xqcisync",
    ];
    let has = |name: &str| exts.contains_key(name);
    let incompatible =
        |a: &str, b: &str| Err(format!("'{a}' and '{b}' extensions are incompatible"));
    let base = |ext: &str, base: &str| Err(format!("'{ext}' is incompatible with {base} base"));
    let zvl = exts.keys().any(|name| {
        name.strip_prefix("zvl")
            .and_then(|rest| rest.strip_suffix('b'))
            .is_some_and(|len| !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()))
    });
    if has("i") && has("e") {
        return incompatible("i", "e");
    }
    if has("f") && has("zfinx") {
        return incompatible("f", "zfinx");
    }
    if zvl && !has("zve32x") {
        return Err("'zvl*b' requires 'v' or 'zve*' extension to also be specified".to_owned());
    }
    if has("xsfvfbfexp16e") && !(has("zvfbfmin") || has("zvfbfa")) {
        return Err(
            "'xsfvfbfexp16e' requires 'zvfbfmin' or 'zvfbfa' extension to also be specified"
                .to_owned(),
        );
    }
    if has("zcd")
        && let Some(ext) = ZCD_OVERLAPS.into_iter().find(|ext| has(ext))
    {
        return incompatible(ext, "zcd");
    }
    if xlen != 32
        && let Some(ext) = RV32_ONLY.into_iter().find(|ext| has(ext))
    {
        return Err(format!("'{ext}' is only supported for 'rv32'"));
    }
    if has("xwchc") && has("d") {
        return incompatible("d", "xwchc");
    }
    if has("xwchc") && has("zcb") {
        return incompatible("xwchc", "zcb");
    }
    if has("zclsd") && has("zcf") {
        return incompatible("zclsd", "zcf");
    }
    if has("y") {
        if xlen == 32 {
            if let Some(ext) = ["zclsd", "zcf"].into_iter().find(|ext| has(ext)) {
                return base(ext, "rv32y");
            }
        } else if let Some(ext) = ["zcd"].into_iter().chain(ZCD_OVERLAPS).find(|ext| has(ext)) {
            return base(ext, "rv64y");
        }
    }
    if has("zcmp") && has("xqccmp") {
        return incompatible("zcmp", "xqccmp");
    }
    if has("zcmt") && has("xqccmt") {
        return incompatible("zcmt", "xqccmt");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EXTENSIONS, Version, apply_lld_implications, entry};
    use std::collections::BTreeMap;

    fn expand(xlen: u32, exts: &[&str]) -> Vec<String> {
        let mut map: BTreeMap<String, Version> = exts
            .iter()
            .map(|name| ((*name).to_owned(), (9, 9)))
            .collect();
        apply_lld_implications(xlen, &mut map);
        map.into_keys().collect()
    }

    #[test]
    fn table_is_sorted_and_closed() {
        assert!(EXTENSIONS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for (name, _, _, implied) in EXTENSIONS {
            for implied in *implied {
                assert!(entry(implied).is_some(), "{name} implies unknown {implied}");
            }
        }
    }

    #[test]
    fn rv32_and_rv64_differ_on_zcf_and_c() {
        assert_eq!(
            expand(32, &["i", "f", "c"]),
            ["c", "f", "i", "zca", "zcf", "zicsr"]
        );
        assert_eq!(
            expand(64, &["i", "f", "c"]),
            ["c", "f", "i", "zca", "zicsr"]
        );
        // Zca with D needs Zcd before it stands for C.
        assert_eq!(
            expand(64, &["i", "d", "zca"]),
            ["d", "f", "i", "zca", "zicsr"]
        );
    }

    #[test]
    fn present_versions_survive_and_unknown_names_imply_nothing() {
        let mut map: BTreeMap<String, Version> = [("i", (2, 1)), ("m", (3, 0)), ("zmmul", (7, 7))]
            .into_iter()
            .chain([("xunknown", (1, 0))])
            .map(|(name, version)| (name.to_owned(), version))
            .collect();
        apply_lld_implications(64, &mut map);
        assert_eq!(map.get("zmmul"), Some(&(7, 7)));
        assert_eq!(map.len(), 4);
    }
}
