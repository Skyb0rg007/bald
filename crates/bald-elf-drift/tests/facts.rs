use bald_elf_drift::Facts;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
};
use bald_input_types::SectionId;

fn object(name: &str, kind: u32, flags: u64) -> Vec<u8> {
    let names = format!("\0{name}\0.shstrtab\0");
    let mut data = vec![0; 64 + 3 * 64];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&1u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&3u16.to_le_bytes());
    data[62..64].copy_from_slice(&2u16.to_le_bytes());
    data[128..132].copy_from_slice(&1u32.to_le_bytes());
    data[132..136].copy_from_slice(&kind.to_le_bytes());
    data[136..144].copy_from_slice(&flags.to_le_bytes());
    data[192..196].copy_from_slice(&(name.len() as u32 + 2).to_le_bytes());
    data[196..200].copy_from_slice(&SHT_STRTAB.to_le_bytes());
    data[216..224].copy_from_slice(&256u64.to_le_bytes());
    data[224..232].copy_from_slice(&(names.len() as u64).to_le_bytes());
    data.extend_from_slice(names.as_bytes());
    data
}
fn classify(name: &str, kind: u32, flags: u64) -> Facts {
    Facts::classify(&object(name, kind, flags), &[SectionId::from_u32(1)])
}
#[test]
fn every_member_contributes_even_when_the_last_member_is_unchanged() {
    let debug = classify(".debug_info", SHT_PROGBITS, 0);
    let data = classify(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE);
    let mut combined = debug;
    combined.merge(data);
    combined.merge(Facts::default());
    assert!(combined.debug());
    assert!(combined.gdb_index());
    assert!(combined.non_alloc_content());
    assert!(!combined.icf_data_only());
    let mut reversed = data;
    reversed.merge(debug);
    reversed.merge(debug);
    assert_eq!(reversed, combined);
}
#[test]
fn allocated_content_and_generated_metadata_leave_compressed_sources_unchanged() {
    for (name, kind, flags) in [
        (".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR),
        (".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE),
        (".symtab", SHT_SYMTAB, 0),
        (".rela.text", SHT_RELA, 0),
    ] {
        assert!(!classify(name, kind, flags).non_alloc_content(), "{name}");
    }
    assert!(classify(".comment", SHT_PROGBITS, 0).non_alloc_content());
    let lines = classify(".zdebug_line", SHT_PROGBITS, 0);
    assert!(lines.debug());
    assert!(!lines.gdb_index());
}
#[test]
fn folding_requires_writable_non_tls_non_executable_data() {
    assert!(classify(".data.values", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE).icf_data_only());
    for (name, flags) in [
        (".data.rel.ro", SHF_ALLOC | SHF_WRITE),
        (".data", SHF_ALLOC),
        (".data", SHF_ALLOC | SHF_WRITE | SHF_TLS),
        (".data", SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR),
    ] {
        assert!(!classify(name, SHT_PROGBITS, flags).icf_data_only());
    }
    assert!(Facts::classify(b"not ELF", &[]).icf_data_only());
    let unknown = Facts::classify(b"not ELF", &[SectionId::from_u32(1)]);
    assert!(unknown.non_alloc_content() && unknown.debug() && unknown.gdb_index());
    assert!(!unknown.icf_data_only());
}
