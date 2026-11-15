//! BFD flag matching for GNU orphan insertion anchors.
use bald_elf_types::{SHT_NOBITS, SHT_NOTE, SHT_REL, SHT_RELA};
const CONTENTS: u32 = 1 << 0;
const ALLOC: u32 = 1 << 1;
const LOAD: u32 = 1 << 2;
const READONLY: u32 = 1 << 3;
const CODE: u32 = 1 << 4;
const TLS: u32 = 1 << 5;
pub fn find<T: Copy>(
    list: &[T],
    statement_of: &impl Fn(T) -> Option<(u32, Option<u32>)>,
    flags: u32,
    sh_type: u32,
    typed: bool,
) -> Option<T> {
    let candidates = || {
        list.iter().filter_map(move |&entry| {
            let (statement_flags, statement_type) = statement_of(entry)?;
            // Notes have their own insertion cursor. They do not become
            // the fallback read-only anchor for ordinary contents.
            if sh_type != SHT_NOTE && statement_type == Some(SHT_NOTE) {
                return None;
            }
            // An untyped statement that loads contents (an empty x86 GOT
            // placeholder) is PROGBITS by then: no NOBITS orphan follows it.
            if typed
                && (statement_type.is_some_and(|t| t != sh_type)
                    || flags & (CONTENTS | LOAD | TLS) == 0 && (statement_flags ^ flags) & READONLY != 0
                    || sh_type == SHT_NOBITS && statement_type.is_none() && statement_flags & LOAD != 0)
            {
                return None;
            }
            Some((entry, statement_flags))
        })
    };
    let last = |mask: u32| candidates().filter(|&(_, look)| (look ^ flags) & mask == 0).map(|(entry, _)| entry).last();
    if !typed && flags & READONLY != 0 && matches!(sh_type, SHT_REL | SHT_RELA) {
        // Relocation orphans follow all read-only contents, including code.
        // Preferring an earlier non-code match inserts empty relocations too
        // early and changes the inherited AT history of later code outputs.
        return last(CONTENTS | ALLOC | LOAD | READONLY | TLS);
    }
    if flags & (ALLOC | CONTENTS | LOAD | TLS) == ALLOC {
        return last(CONTENTS | ALLOC | LOAD | READONLY | CODE | TLS).or_else(|| last(ALLOC));
    }
    if let Some(found) = last(CONTENTS | ALLOC | LOAD | READONLY | CODE | TLS) {
        return Some(found);
    }
    if flags & CODE != 0 && flags & ALLOC != 0 {
        // A writable code section will do.
        last(CONTENTS | ALLOC | LOAD | CODE | TLS)
    } else if flags & READONLY != 0 && flags & ALLOC != 0 {
        // `.rodata` can go after `.text`.
        last(CONTENTS | ALLOC | LOAD | READONLY)
    } else if flags & TLS != 0 && flags & ALLOC != 0 {
        // `.tdata` after `.data`, `.tbss` after `.tdata`, and the two stay
        // together in that order.
        let mut found = None;
        let mut seen_tls = false;
        for (entry, look) in list.iter().filter_map(|&entry| Some((entry, statement_of(entry)?.0))) {
            let differ = look ^ (flags | LOAD | CONTENTS);
            if differ & (TLS | ALLOC) == 0 {
                if look & LOAD == 0 && flags & LOAD != 0 {
                    break;
                }
                found = Some(entry);
                seen_tls = true;
            } else if seen_tls {
                break;
            } else if differ & (CONTENTS | ALLOC | LOAD) == 0 {
                found = Some(entry);
            }
        }
        found
    } else if flags & CONTENTS != 0 && flags & ALLOC != 0 {
        // `.data` after `.rodata`.
        last(CONTENTS | ALLOC | LOAD | TLS)
    } else if flags & ALLOC != 0 {
        // `.bss` after any allocated section.
        last(ALLOC)
    } else {
        None
    }
}
