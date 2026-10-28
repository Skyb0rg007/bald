use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_layout_script_types::OutSecs;

#[test]
fn explicit_noload_accepts_synthetic_payload_on_small_and_wide_name_tables() {
    for fillers in [0, 256] {
        let mut outputs = OutSecs::default();
        for index in 0..fillers {
            outputs.get_sec(
                format!(".filler{index}").as_bytes(),
                SHF_ALLOC,
                SHT_PROGBITS,
            );
        }
        let flags = SHF_ALLOC | SHF_WRITE;
        let scripted = outputs.get_script_sec(b".got.plt", flags, SHT_NOBITS, 0);
        assert_eq!(outputs.get_sec(b".got.plt", flags, SHT_PROGBITS), scripted);
        assert_eq!(outputs.secs[scripted].sh_type, SHT_NOBITS);
        let ordinary = outputs.get_sec(b".ordinary", flags, SHT_NOBITS);
        assert_ne!(outputs.get_sec(b".ordinary", flags, SHT_PROGBITS), ordinary);
    }
}
