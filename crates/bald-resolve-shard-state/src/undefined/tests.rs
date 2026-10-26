use super::*;
use bald_elf_types::{STT_FUNC, STT_OBJECT};

#[test]
fn weak_untyped_history_is_independent_at_word_and_growth_boundaries() {
    let mut history = UndefinedTypes::default();
    for index in [0, 63, 64, 65, 4095, 4096] {
        let mut global = Global::undefined(b"name");
        for (file, symbol_type, weak) in [
            (0, STT_NOTYPE, true),
            (1, STT_FUNC, true),
            (2, STT_OBJECT, false),
        ] {
            history.observe(
                true,
                index,
                &mut global,
                Declaration {
                    file: FileId::from_u32(file),
                    symbol_type,
                    weak,
                },
            );
            assert_eq!(global.undef_type, STT_NOTYPE);
        }
        assert_eq!(
            global.strong_ref,
            Some(StrongReference::File(FileId::from_u32(2)))
        );
        let mut adjacent = Global::undefined(b"other");
        history.observe(
            true,
            index + 8192,
            &mut adjacent,
            Declaration {
                file: FileId::from_u32(4),
                symbol_type: STT_FUNC,
                weak: false,
            },
        );
        assert_eq!(adjacent.undef_type, STT_FUNC);
    }
}
#[test]
fn gnu_metadata_uses_the_first_typed_declaration_without_weak_history_storage() {
    let mut history = UndefinedTypes::default();
    let mut global = Global::undefined(b"name");
    for (symbol_type, weak) in [(STT_NOTYPE, false), (STT_OBJECT, true), (STT_FUNC, false)] {
        history.observe(
            false,
            usize::MAX,
            &mut global,
            Declaration {
                file: FileId::from_u32(1),
                symbol_type,
                weak,
            },
        );
    }
    assert_eq!(global.undef_type, STT_OBJECT);
    assert!(history.weak_untyped.is_empty());
}
