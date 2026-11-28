use bald_binary_read::endian::{ByteOrder, Le};
use bald_elf_drift::Facts;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB};
use bald_input_types::SectionId;

fn object(name: &str, kind: u32, flags: u64) -> Vec<u8> {
    let names = format!("\0{name}\0.shstrtab\0");
    let mut data = vec![0; 64 + 3 * 64];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 16, 1u16);
    Le::put_at(&mut data, 18, 62u16);
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 40, 64u64);
    Le::put_at(&mut data, 52, 64u16);
    Le::put_at(&mut data, 58, 64u16);
    Le::put_at(&mut data, 60, 3u16);
    Le::put_at(&mut data, 62, 2u16);
    Le::put_at(&mut data, 128, 1u32);
    Le::put_at::<u32>(&mut data, 132, kind);
    Le::put_at::<u64>(&mut data, 136, flags);
    Le::put_at::<u32>(&mut data, 192, name.len() as u32 + 2);
    Le::put_at::<u32>(&mut data, 196, SHT_STRTAB);
    Le::put_at(&mut data, 216, 256u64);
    Le::put_at(&mut data, 224, names.len() as u64);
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
