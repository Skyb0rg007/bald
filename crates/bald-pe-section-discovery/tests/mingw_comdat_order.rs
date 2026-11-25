use bald_coff::CoffObject;
use bald_pe_section_discovery::{DiscoveryOptions, discover};
use bald_pe_write_types::InputSectionRef;
use rustc_hash::FxHashMap;
use std::process::Command;

/// LLD's MinGW mode strips the `$suffix` of a COMDAT `.text$x`, `.data$x`,
/// `.rdata$x`, `.pdata$x`, `.xdata$x` or `.eh_frame$x` (`shouldStripSectionSuffix`:
/// the suffix is only the group name), so such sections keep input order
/// with plain `.text`; non-COMDAT `$` sections are still sorted by name.
#[test]
fn mingw_comdat_dollar_sections_keep_input_order() {
    let dir = std::env::temp_dir().join(format!("bald-mingw-comdat-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("c1.s");
    std::fs::write(
        &source,
        ".section .text$zz,\"xr\",discard,zz\n.globl zz\nzz: .byte 1\n.section .text$mm,\"xr\"\n.byte 2\n\
         .section .text$aa,\"xr\",discard,aa\n.globl aa\naa: .byte 3\n.text\n.byte 4\n",
    )
    .unwrap();
    let object = dir.join("c1.o");
    let Ok(status) = Command::new("llvm-mc")
        .args(["-triple", "x86_64-w64-windows-gnu", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&source)
        .status()
    else {
        eprintln!("skipping: llvm-mc missing");
        return;
    };
    assert!(status.success());
    let bytes = std::fs::read(&object).unwrap();
    let objects = vec![CoffObject::parse("c1.o", &bytes).unwrap()];
    let kept = vec![vec![true; objects[0].sections.len()]];
    let options = DiscoveryOptions { mingw: true, mingw_names: true, ..DiscoveryOptions::default() };
    let discovered = discover(&objects, &kept, None, &FxHashMap::default(), options);
    let key = |wanted: &[u8]| {
        let index = (0..objects[0].sections.len()).find(|&i| objects[0].section_name_at(i) == wanted).unwrap();
        let input = InputSectionRef::from_indices_unchecked(0, index);
        discovered.contributions.iter().find(|c| c.0 == input).unwrap().2
    };
    // The COMDATs share the plain section's key, so the stable sort keeps
    // them in input order; the plain `$mm` section sorts after them.
    assert_eq!(key(b".text$zz"), key(b".text"));
    assert_eq!(key(b".text$aa"), key(b".text"));
    assert!(key(b".text$mm") > key(b".text"));
    std::fs::remove_dir_all(&dir).ok();
}
