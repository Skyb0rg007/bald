//! Archive extraction follows the PHDR consumer's frontend phase.
use bald_script_expr::Expr;
use bald_script_sections::{Command, SecCommand, Sections};

pub(super) fn value_refs<'a>(script: &'a Sections) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut read = |expression: &'a Expr| expression.value_refs(&mut out);
    // BFD does not extract archive members for PHDR expressions. LLD AT
    // expressions are late consumers; FLAGS is checked before extraction.
    if script.lld {
        for declaration in script.phdrs() {
            if let Some(expression) = &declaration.at {
                read(expression);
            }
        }
    }
    for region in script.regions() {
        read(&region.origin);
        read(&region.length);
    }
    for command in script.commands().iter() {
        match command {
            Command::Assign(assignment) => read(&assignment.expr),
            Command::Assert(expression, _) => read(expression),
            Command::Output(section) => {
                for expression in section.addr.iter().chain(&section.align).chain(&section.at) {
                    read(expression);
                }
                for command in &section.body {
                    match command {
                        SecCommand::Assign(assignment) => read(&assignment.expr),
                        SecCommand::Data(data) => read(&data.expr),
                        SecCommand::Input(_) | SecCommand::Fill(_) => {}
                    }
                }
            }
            Command::Discard(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phdr_archive_roots_follow_consumer_phase_without_hiding_other_reads() {
        for lld in [false, true] {
            let script = bald_script_parse::parse_linking_for(
                "PHDRS { text PT_LOAD AT(physical) FLAGS(permission); } SECTIONS { .text : { LONG(ordinary) } :text }",
                None, false, lld,
            ).unwrap().sections.unwrap();
            let reads = value_refs(&script);
            assert!(reads.contains(&b"ordinary".as_slice()));
            assert!(!reads.contains(&b"permission".as_slice()));
            assert_eq!(reads.contains(&b"physical".as_slice()), lld);
            let script = bald_script_parse::parse_linking_for(
                "PHDRS { text PT_LOAD FLAGS(permission); } result = permission; SECTIONS { .text : { BYTE(1) } :text }",
                None, false, lld,
            ).unwrap().sections.unwrap();
            assert!(value_refs(&script).contains(&b"permission".as_slice()));
        }
    }
}
