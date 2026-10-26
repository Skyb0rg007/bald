//! Undefined declaration metadata in each frontend's native input order.
use bald_elf_types::STT_NOTYPE;
use bald_input_types::FileId;
use bald_resolve_types::{Global, StrongReference};

pub struct Declaration {
    pub file: FileId,
    pub symbol_type: u8,
    pub weak: bool,
}

#[derive(Default)]
pub struct UndefinedTypes {
    // A typed weak declaration records itself in Global::undef_type; a strong
    // declaration records itself in strong_ref. Only weak NOTYPE needs a bit.
    weak_untyped: Vec<u64>,
}
impl UndefinedTypes {
    #[inline(always)]
    pub fn observe(
        &mut self,
        lld: bool,
        index: usize,
        global: &mut Global<'_>,
        declaration: Declaration,
    ) {
        let had_strong = global.strong_ref.is_some();
        if !declaration.weak && !had_strong {
            global.strong_ref = Some(StrongReference::File(declaration.file));
        }
        if !lld {
            // GNU keeps the first non-NOTYPE, independent of binding strength.
            if declaration.symbol_type != STT_NOTYPE && global.undef_type == STT_NOTYPE {
                global.undef_type = declaration.symbol_type;
            }
            return;
        }
        // LLD keeps the first undefined declaration's type, even when later
        // references strengthen its binding or provide a non-NOTYPE type.
        if had_strong || global.undef_type != STT_NOTYPE {
            return;
        }
        let (word, mask) = (index / 64, 1u64 << (index % 64));
        if self
            .weak_untyped
            .get(word)
            .is_some_and(|seen| seen & mask != 0)
        {
            return;
        }
        global.undef_type = declaration.symbol_type;
        if declaration.weak && declaration.symbol_type == STT_NOTYPE {
            if self.weak_untyped.len() <= word {
                self.weak_untyped.resize(word + 1, 0);
            }
            self.weak_untyped[word] |= mask;
        }
    }
}

#[cfg(test)]
mod tests;
