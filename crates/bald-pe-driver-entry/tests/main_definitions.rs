use bald_pe_driver_entry::main_definitions;
use bald_pe_extract_types::ExtractionCache;

fn indexed(names: &[&[u8]], i386: bool) -> [bool; 4] {
    let mut cache = ExtractionCache::default();
    for name in names {
        let id = cache.names.intern(name);
        cache.definers.resize(id + 1, None);
        cache.definers[id] = Some((0, 0));
    }
    main_definitions(&mut None, &cache, i386)
}

#[test]
fn plain_mangled_and_stdcall_mains_keep_all_four_inference_bits() {
    assert_eq!(indexed(&[b"main", b"wmain", b"WinMain", b"wWinMain"], false), [true; 4]);
    assert_eq!(
        indexed(&[b"?main@@YAHXZ", b"?wmain@@YAHXZ", b"?WinMain@@YAHXZ", b"?wWinMain@@YAHXZ"], false),
        [true; 4]
    );
    assert_eq!(indexed(&[b"_main", b"_wmain", b"_WinMain@16", b"_wWinMain@16"], true), [true; 4]);
    assert_eq!(indexed(&[b"@main@12", b"_wmain@12", b"WinMain@@16", b"wWinMain@@16"], true), [true; 4]);
}

#[test]
fn prefix_lookalikes_and_undefined_names_do_not_infer_a_main() {
    assert_eq!(
        indexed(&[b"main_helper", b"wmain_other", b"WinMainHelper", b"wWinMainMore", b"_main"], false),
        [false; 4]
    );
    let mut cache = ExtractionCache::default();
    cache.names.intern(b"main");
    assert_eq!(main_definitions(&mut None, &cache, false), [false; 4]);
}
