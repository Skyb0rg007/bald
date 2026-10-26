//! PHDR options are evaluated in frontend-specific phases, not at segment VMA.
use bald_script_expr::{Env, Expr, SectionRef};
use std::cell::{Cell, RefCell};

pub(super) fn evaluate(
    expression: &Expr,
    layout: &dyn Env,
    flags: bool,
    elf_header_size: u64,
    warnings: Option<&RefCell<Vec<String>>>,
) -> bald_error::Result<u64> {
    evaluate_for(expression, layout, flags, elf_header_size, false, warnings)
}

pub(super) fn evaluate_partial_flags(
    expression: &Expr,
    layout: &dyn Env,
    elf_header_size: u64,
    warnings: Option<&RefCell<Vec<String>>>,
) -> bald_error::Result<u64> {
    evaluate_for(expression, layout, true, elf_header_size, true, warnings)
}

fn evaluate_for(
    expression: &Expr,
    layout: &dyn Env,
    flags: bool,
    elf_header_size: u64,
    partial: bool,
    warnings: Option<&RefCell<Vec<String>>>,
) -> bald_error::Result<u64> {
    let phase = Phase {
        layout,
        partial,
        warnings,
        flags,
        elf_header_size,
        unresolved: Cell::new(false),
        dot_used: Cell::new(false),
    };
    let result = bald_script_expr::eval(expression, &phase);
    if layout.lld() && phase.dot_used.get() {
        return Err(bald_error::message(
            bald_error::ErrorKind::MalformedInput,
            "location counter is unavailable in PHDRS expressions",
        ));
    }
    if partial && !layout.lld() && phase.unresolved.get() {
        return Err(bald_error::message(
            bald_error::ErrorKind::InvalidInvocation,
            "nonconstant expression for phdr flags",
        ));
    }
    // BFD leaves an unresolved PHDR option at its initial value, zero.
    // Arithmetic and missing-region diagnostics still belong to the evaluator.
    if !layout.lld() && phase.unresolved.get() {
        return Ok(0);
    }
    result
}

struct Phase<'a> {
    layout: &'a dyn Env,
    flags: bool,
    partial: bool,
    warnings: Option<&'a RefCell<Vec<String>>>,
    elf_header_size: u64,
    unresolved: Cell<bool>,
    dot_used: Cell<bool>,
}
impl Env for Phase<'_> {
    fn lld(&self) -> bool {
        self.layout.lld()
    }
    fn dot(&self) -> u64 {
        self.dot_used.set(true);
        0
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        if self.lld() && self.flags {
            return None;
        }
        let value = self.layout.symbol(name);
        if value.is_none() {
            self.unresolved.set(true);
        }
        value
    }
    fn defined(&self, name: &[u8]) -> bool {
        !(self.lld() && self.flags) && self.layout.defined(name)
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        if self.partial && !self.lld() {
            self.unresolved.set(true);
        }
        self.layout
            .section(name)
            .map(|(_, size)| (0, if self.lld() { 0 } else { size }))
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        self.layout.section_exists(name)
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        if !self.lld() {
            self.unresolved.set(true);
        }
        self.layout.section_identity(name)
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        self.layout.section_ref(section).map(|(_, size)| (0, size))
    }
    fn section_lma(&self, name: &[u8]) -> Option<u64> {
        if !self.lld() {
            self.unresolved.set(true);
        }
        self.layout.section(name).map(|_| 0)
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        if self.partial && !self.lld() {
            self.unresolved.set(true);
        }
        self.layout
            .section_align(name)
            .map(|align| if self.lld() && self.flags { 1 } else { align })
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.layout.region(name).or_else(|| {
            if self.lld() {
                return None;
            }
            if let Some(warnings) = self.warnings {
                let message = format!(
                    "memory region `{}` not declared",
                    String::from_utf8_lossy(name)
                );
                let mut warnings = warnings.borrow_mut();
                if !warnings.contains(&message) {
                    warnings.push(message);
                }
            }
            Some((0, u64::MAX))
        })
    }
    fn headers_size(&self) -> u64 {
        if self.partial && !self.lld() {
            self.unresolved.set(true);
        }
        if self.lld() { self.elf_header_size } else { 0 }
    }
    fn max_page_size(&self) -> u64 {
        self.layout.max_page_size()
    }
    fn common_page_size(&self) -> u64 {
        self.layout.common_page_size()
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.layout.segment_start(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Inputs(bool);
    impl Env for Inputs {
        fn lld(&self) -> bool {
            self.0
        }
        fn dot(&self) -> u64 {
            0x600000
        }
        fn symbol(&self, name: &[u8]) -> Option<u64> {
            match name {
                b"chosen" | b"permission" => Some(5),
                b"_start" => Some(0x600000),
                _ => None,
            }
        }
        fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
            (name == b".text").then_some((0x600000, 12))
        }
        fn section_align(&self, name: &[u8]) -> Option<u64> {
            (name == b".text").then_some(4)
        }
        fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
            (name == b"FLASH").then_some((0x800000, 0x10000))
        }
        fn headers_size(&self) -> u64 {
            176
        }
        fn max_page_size(&self) -> u64 {
            4096
        }
        fn common_page_size(&self) -> u64 {
            4096
        }
    }
    fn value(text: &str, lld: bool, flags: bool) -> bald_error::Result<u64> {
        evaluate(
            &bald_script_parse::parse_expression_for(text, lld).unwrap(),
            &Inputs(lld),
            flags,
            64,
            None,
        )
    }
    #[test]
    fn permissions_observe_input_definitions_and_frontend_phase() {
        for (text, gnu, lld) in [
            ("4 | DEFINED(_start)", Some(5), Some(4)),
            ("chosen", Some(5), None),
            ("permission", Some(5), None),
            ("5 | (_start & 0)", Some(5), None),
            (". == 0 ? 5 : 4", Some(5), None),
            ("5 | (ADDR(.text) >> 20)", Some(0), Some(5)),
            ("5 | (LOADADDR(.text) >> 20)", Some(0), Some(5)),
            ("SIZEOF(.text)", Some(12), Some(0)),
            ("ALIGNOF(.text)", Some(4), Some(1)),
            ("5 | missing", Some(0), None),
            ("1 ? 5 : missing", Some(5), Some(5)),
            ("ORIGIN(FLASH) == 0x800000 ? 5 : 6", Some(5), Some(5)),
        ] {
            assert_eq!(value(text, false, true).ok(), gnu, "GNU FLAGS({text})");
            assert_eq!(value(text, true, true).ok(), lld, "LLD FLAGS({text})");
        }
    }
    #[test]
    fn physical_addresses_keep_final_symbols_and_early_section_queries() {
        for (text, gnu, lld) in [
            ("chosen", Some(5), Some(5)),
            (".", Some(0), None),
            ("0x800000 + ADDR(.text)", Some(0), Some(0x800000)),
            ("0x800000 + LOADADDR(.text)", Some(0), Some(0x800000)),
            ("SIZEOF(.text)", Some(12), Some(0)),
            ("ALIGNOF(.text)", Some(4), Some(4)),
            ("SIZEOF_HEADERS", Some(0), Some(64)),
            ("missing", Some(0), None),
            ("1 ? 0x800000 : .", Some(0x800000), Some(0x800000)),
            (
                "ORIGIN(FLASH) + LENGTH(FLASH)",
                Some(0x810000),
                Some(0x810000),
            ),
        ] {
            assert_eq!(value(text, false, false).ok(), gnu, "GNU AT({text})");
            assert_eq!(value(text, true, false).ok(), lld, "LLD AT({text})");
        }
        assert!(value("1 / (chosen - 5)", false, false).is_err());
        assert_eq!(value("ORIGIN(missing)", false, true).unwrap(), 0);
        assert_eq!(value("5 + ORIGIN(missing)", false, true).unwrap(), 5);
        assert_eq!(value("LENGTH(missing)", false, true).unwrap(), u64::MAX);
        assert!(value("ORIGIN(missing)", true, true).is_err());
    }
}

#[cfg(test)]
mod partial_tests {
    use super::*;
    struct Inputs(bool);
    impl Env for Inputs {
        fn lld(&self) -> bool {
            self.0
        }
        fn dot(&self) -> u64 {
            0
        }
        fn headers_size(&self) -> u64 {
            64
        }
        fn max_page_size(&self) -> u64 {
            4096
        }
        fn common_page_size(&self) -> u64 {
            4096
        }
        fn symbol(&self, name: &[u8]) -> Option<u64> {
            (name == b"chosen").then_some(5)
        }
        fn defined(&self, name: &[u8]) -> bool {
            name == b"chosen"
        }
        fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
            (name == b".text").then_some((0x400000, 12))
        }
        fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
            (name == b"FLASH").then_some((0x800000, 65536))
        }
    }
    #[test]
    fn flags_are_checked_even_without_a_program_header_table() {
        for (text, gnu, lld) in [
            ("5", Some(5), Some(5)),
            ("chosen", Some(5), None),
            ("missing", None, None),
            ("SIZEOF(.text)", None, Some(0)),
            ("ADDR(.text)", None, Some(0)),
            ("1 ? 5 : SIZEOF(.text)", Some(5), Some(5)),
            ("DEFINED(chosen)", Some(1), Some(0)),
            ("ORIGIN(FLASH)", Some(0x800000), Some(0x800000)),
            ("5 + ORIGIN(missing)", Some(5), None),
        ] {
            for (personality, expected) in [(false, gnu), (true, lld)] {
                let expression =
                    bald_script_parse::parse_expression_for(text, personality).unwrap();
                assert_eq!(
                    evaluate_partial_flags(&expression, &Inputs(personality), 64, None).ok(),
                    expected,
                    "lld={personality} {text}"
                );
            }
        }
    }
}
