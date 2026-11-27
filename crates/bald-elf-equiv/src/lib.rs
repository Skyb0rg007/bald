//! Order-insensitive equivalence of linked ELF outputs.
//!
//! Compares what a program can observe (sections, segments, dynamic tags,
//! symbols, dynamic relocations and symbol contents) while ignoring orders
//! that `clanker-docs/output-order-policy.md` leaves free. Runtime-visible orders
//! (`DT_NEEDED`, init/fini arrays, IRELATIVE) are compared exactly.
pub mod compare;
pub mod model;

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn a_linked_file_is_equivalent_to_itself() {
        let path = std::env::current_exe().unwrap();
        let (left, right) = (crate::model::model_file(&path).unwrap(), crate::model::model_file(&path).unwrap());
        assert!(crate::compare::compare(&left, &right).is_empty());
        assert!(!left.sections.is_empty() && !left.symtab.is_empty());
    }
}
