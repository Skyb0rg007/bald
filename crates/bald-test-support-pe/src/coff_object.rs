//! Hand-built COFF objects: sections with relocations, and symbols with
//! whole auxiliary records.

/// Code, read/execute, byte aligned.
pub const TEXT: u32 = 0x6010_0020;
pub const DATA: u32 = 0xc010_0040;
pub const READ: u32 = 0x4010_0040;
pub const COMDAT: u32 = 0x1000;

/// A section of a hand-built COFF object; relocations are (offset, symbol
/// index, type).
pub struct RawSection {
    pub name: String,
    pub body: Vec<u8>,
    pub chars: u32,
    pub relocations: Vec<(u32, u32, u16)>,
}

pub fn section(name: &str, body: &[u8], chars: u32, relocations: &[(u32, u32, u16)]) -> RawSection {
    RawSection { name: name.to_owned(), body: body.to_vec(), chars, relocations: relocations.to_vec() }
}

/// A symbol of a hand-built COFF object: section -1 is absolute, 0
/// undefined; `aux` holds whole 18-byte records.
#[derive(Clone)]
pub struct RawSymbol {
    pub name: String,
    pub value: u32,
    pub section: i16,
    pub class: u8,
    pub aux: Vec<u8>,
}

pub fn sym(name: &str, value: u32, section: i16, class: u8) -> RawSymbol {
    RawSymbol { name: name.to_owned(), value, section, class, aux: Vec::new() }
}

impl RawSymbol {
    pub fn aux(self, aux: Vec<u8>) -> Self {
        RawSymbol { aux, ..self }
    }
}

/// A section definition's auxiliary record.
pub fn section_aux(length: u32, number: u16, selection: u8) -> Vec<u8> {
    let mut aux = vec![0u8; 18];
    aux[..4].copy_from_slice(&length.to_le_bytes());
    aux[12..14].copy_from_slice(&number.to_le_bytes());
    aux[14] = selection;
    aux
}

/// A weak external's auxiliary record: its fallback's symbol index and search
/// kind.
pub fn weak_aux(fallback: u32, search: u32) -> Vec<u8> {
    let mut aux = vec![0u8; 18];
    aux[..4].copy_from_slice(&fallback.to_le_bytes());
    aux[4..8].copy_from_slice(&search.to_le_bytes());
    aux
}

/// The bytes of a `machine` COFF object of `sections` and `symbols`; long
/// names go to the string table, section names first.
pub fn coff_object(sections: &[RawSection], symbols: &[RawSymbol], machine: u16) -> Vec<u8> {
    let mut data = vec![0u8; 20 + 40 * sections.len()];
    data[..2].copy_from_slice(&machine.to_le_bytes());
    data[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    let mut strings = vec![0u8; 4];
    let mut intern = |text: &str| {
        let offset = strings.len() as u32;
        strings.extend(text.as_bytes());
        strings.push(0);
        offset
    };
    let put = |data: &mut Vec<u8>, at: usize, value: u32| data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    for (i, section) in sections.iter().enumerate() {
        let at = 20 + i * 40;
        let encoded =
            if section.name.len() <= 8 { section.name.clone() } else { format!("/{}", intern(&section.name)) };
        data[at..at + encoded.len()].copy_from_slice(encoded.as_bytes());
        put(&mut data, at + 16, section.body.len() as u32);
        let offset = data.len() as u32;
        put(&mut data, at + 20, offset);
        data.extend(&section.body);
        let offset = data.len() as u32;
        put(&mut data, at + 24, offset);
        data[at + 32..at + 34].copy_from_slice(&(section.relocations.len() as u16).to_le_bytes());
        put(&mut data, at + 36, section.chars);
        for &(offset, index, kind) in &section.relocations {
            data.extend(offset.to_le_bytes());
            data.extend(index.to_le_bytes());
            data.extend(kind.to_le_bytes());
        }
    }
    let table = data.len();
    for symbol in symbols {
        if symbol.name.len() <= 8 {
            let mut encoded = [0u8; 8];
            encoded[..symbol.name.len()].copy_from_slice(symbol.name.as_bytes());
            data.extend(encoded);
        } else {
            data.extend(0u32.to_le_bytes());
            data.extend(intern(&symbol.name).to_le_bytes());
        }
        data.extend(symbol.value.to_le_bytes());
        data.extend(symbol.section.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        data.extend([symbol.class, (symbol.aux.len() / 18) as u8]);
        data.extend(&symbol.aux);
    }
    put(&mut data, 8, table as u32);
    let count = ((data.len() - table) / 18) as u32;
    put(&mut data, 12, count);
    let length = strings.len() as u32;
    strings[..4].copy_from_slice(&length.to_le_bytes());
    data.extend(strings);
    data
}
