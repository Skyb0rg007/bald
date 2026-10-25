use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_DYNAMIC, SHT_PROGBITS, SHT_STRTAB};
use bald_layout_bin_script::linker_made;
use bald_layout_script_types::OutSecs;

#[test]
fn generated_lookup_keeps_first_marked_section_and_backend_properties() {
    let mut outputs = OutSecs::default();
    outputs.add_unique(b".dynamic", SHF_ALLOC, SHT_DYNAMIC);
    let first = outputs.add_unique(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC);
    outputs.secs[first.index()].size = 24;
    outputs.secs[first.index()].set_generated_alignment(16);
    let later = outputs.add_unique(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC);
    outputs.secs[later.index()].size = 48;
    outputs.secs[later.index()].set_generated_alignment(8);
    let property = outputs.add_unique(b".note.gnu.property", 0, SHT_PROGBITS);
    outputs.secs[property.index()].size = 12;
    outputs.secs[property.index()].set_metadata_alignment(4);
    let pending = outputs.add_unique(b".dynstr", SHF_ALLOC, SHT_STRTAB);
    outputs.secs[pending.index()].set_generated_alignment(1);
    outputs.secs[pending.index()].size = 99;
    let unknown = outputs.add_unique(b".ordinary", SHF_ALLOC, SHT_PROGBITS);
    outputs.secs[unknown.index()].set_generated_alignment(4);

    let generated = linker_made(&outputs.secs);
    assert_eq!(generated.len(), 3);
    let dynamic = generated
        .iter()
        .find(|section| section.name == b".dynamic")
        .unwrap();
    assert_eq!(dynamic.id, Some(first));
    assert_eq!(
        (dynamic.sh_type, dynamic.size, dynamic.align, dynamic.flags),
        (SHT_DYNAMIC, 24, 16, SHF_ALLOC | SHF_WRITE)
    );
    let note = generated
        .iter()
        .find(|section| section.name == b".note.gnu.property")
        .unwrap();
    assert_eq!(note.id, Some(property));
    assert_eq!(
        (note.sh_type, note.size, note.align, note.flags),
        (SHT_PROGBITS, 12, 4, SHF_ALLOC)
    );
    let empty = generated
        .iter()
        .find(|section| section.name == b".dynstr")
        .unwrap();
    assert_eq!(empty.id, Some(pending));
    assert_eq!(empty.size, 0);
}
