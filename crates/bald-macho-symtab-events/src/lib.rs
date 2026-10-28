//! Deferred Mach-O symbol-table records and their byte-name identities.
use bald_macho_names::NameId;
use bald_macho_types::Nlist64;

pub enum Name<'data> {
    Bytes(&'data [u8]),
    Owned(Vec<u8>),
    Named(NameId),
}

pub enum Event<'data> {
    Symbol {
        name: Name<'data>,
        n_type: u8,
        n_sect: u8,
        n_desc: u16,
        n_value: u64,
    },
    Intern(Name<'data>),
    Defined(&'data [u8], Nlist64),
}

pub fn symbol<'data>(name: Name<'data>, n_type: u8, n_sect: u8, n_value: u64) -> Event<'data> {
    Event::Symbol {
        name,
        n_type,
        n_sect,
        n_desc: 0,
        n_value,
    }
}
