//! Where the first re-placing patch puts its segments and moved tables.

use bald_elf_replace_image::Image;
use bald_elf_replace_state::{Area, State};
use bald_elf_types::PT_LOAD;

const MIB: u64 = 1 << 20;

fn align(value: u64, to: u64) -> u64 {
    value.div_ceil(to) * to
}

fn section_size(image: &Image<'_>, name: &[u8]) -> u64 {
    image
        .elf
        .find(name)
        .map_or(0, |i| image.elf.sections[i].size)
}

/// The next free address and file offset.
struct At(u64, u64);

impl At {
    fn take(&mut self, capacity: u64, align_to: u64) -> Area {
        let capacity = align(capacity, align_to);
        let area = Area {
            vaddr: self.0,
            offset: self.1,
            used: 0,
            capacity,
        };
        self.0 += capacity;
        self.1 += capacity;
        area
    }
}

/// A fresh state: three segments above the image, each with room for the
/// image's own share of what they hold to grow by a quarter.
pub fn first(image: &Image<'_>, generation: [u8; 16], file_len: u64) -> State {
    let page = image
        .elf
        .segments
        .iter()
        .filter(|s| s.kind == PT_LOAD)
        .map(|s| s.align)
        .max()
        .unwrap_or(0x1000)
        .max(0x1000);
    let mut at = At(
        align(image.loaded_end(), page) + page,
        align(file_len, page),
    );
    let text = section_size(image, b".text");
    let code = at.take((text / 4).max(4 * MIB), page);
    // The read-only segment: the moved tables, then constants.
    let start = (at.0, at.1);
    let eh_frame = at.take(section_size(image, b".eh_frame") * 2 + MIB, 16);
    let eh_frame_hdr = at.take(section_size(image, b".eh_frame_hdr") * 2 + MIB / 4, 16);
    let rela_dyn = at.take(section_size(image, b".rela.dyn") * 2 + MIB / 4, 16);
    let constants = at.take((section_size(image, b".rodata") / 4).max(4 * MIB), 16);
    let read_only = align(at.0 - start.0, page);
    at = At(start.0 + read_only, start.1 + read_only);
    let data = at.take((section_size(image, b".data") / 4).max(MIB), page);
    State {
        generation,
        output_size: file_len,
        code,
        // Constants follow the tables: their space counts as used.
        rodata: Area {
            vaddr: start.0,
            offset: start.1,
            used: constants.vaddr - start.0,
            capacity: read_only,
        },
        data,
        eh_frame,
        eh_frame_hdr,
        rela_dyn,
        regions: Vec::new(),
        original_symbols: original_symbols(image),
        empty_abbreviations: None,
        objects: Vec::new(),
    }
}

fn original_symbols(image: &Image<'_>) -> [u64; 5] {
    let Some(table) = image.symtab else {
        return [0; 5];
    };
    let symtab = image.elf.sections[table];
    let strtab = usize::try_from(symtab.link)
        .ok()
        .and_then(|i| image.elf.sections.get(i))
        .copied()
        .unwrap_or_default();
    [
        symtab.offset,
        symtab.size,
        u64::from(symtab.info),
        strtab.offset,
        strtab.size,
    ]
}

/// The end of the file data the state's segments and regions take.
pub fn end(state: &State) -> u64 {
    let segments = [state.code, state.rodata, state.data]
        .iter()
        .map(|a| a.offset + a.capacity)
        .max()
        .unwrap_or(0);
    state
        .regions
        .iter()
        .map(|r| r.offset + r.capacity)
        .max()
        .unwrap_or(0)
        .max(segments)
}
