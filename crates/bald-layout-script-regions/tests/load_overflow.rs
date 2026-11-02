use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_layout_script_regions::{RegionChecks, advance_load_region};
use bald_layout_script_types::OutSecs;
use bald_script_sections::OutputSection;
use bald_script_symbol_types::snapshots::Region;

#[test]
fn explicit_load_regions_check_full_empty_and_alignment_skipped_ranges() {
    for (length, lma, explicit, fails) in [
        (0x100, 0x1100, true, true),
        (0x100, 0x1200, true, true),
        (0, 0x1000, true, true),
        (0x100, 0x10ff, true, false),
        // GNU does not spend inherited history outside the region.
        (0x100, 0x1200, false, false),
    ] {
        let mut outputs = OutSecs::default();
        let index = outputs.get_sec(b".data", SHF_ALLOC, SHT_PROGBITS);
        outputs.secs[index].size = 1;
        let output = OutputSection { lma_region: explicit.then(|| "FLASH".into()), ..OutputSection::default() };
        let mut regions = [Region { name: "FLASH".into(), origin: 0x1000, length, cursor: 0x1000 }];
        let mut checks = RegionChecks::default();
        advance_load_region(
            &mut regions,
            &mut checks,
            &outputs.secs[index],
            Some(&output),
            (None, Some(0)),
            (false, true),
            (0, lma),
        );
        assert_eq!(checks.finish(&regions, false).is_err(), fails, "length={length:#x}, lma={lma:#x}");
    }
}
