use super::{native_order_independent, parse};
use bald_coff::CoffObject;
use std::process::Command;
fn object(source: &str) -> Option<Vec<u8>> {
    if Command::new("clang").arg("--version").output().is_err() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let asm = dir.path().join("source.s");
    let output = dir.path().join("source.obj");
    std::fs::write(&asm, source).unwrap();
    let status = Command::new("clang")
        .args(["-target", "x86_64-w64-windows-gnu", "-c"])
        .arg(&asm)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    Some(std::fs::read(output).unwrap())
}
const BASE: &str = ".data\n.globl anchor\nanchor:.long 1\n";
#[test]
fn common_sizes_and_alignment_are_coalescing_inputs_not_definition_precedence() {
    let Some(a) = object(&format!("{BASE}.comm values,16,2\n")) else {
        return;
    };
    let Some(b) = object(&format!(
        "{BASE}.comm values,32,2\n.section .drectve,\"yn\"\n.ascii \" /ALIGNCOMM:values,10\"\n"
    )) else {
        return;
    };
    let a = CoffObject::parse("one", &a).unwrap();
    let b = CoffObject::parse("two", &b).unwrap();
    let a = parse(&a).unwrap();
    let b = parse(&b).unwrap();
    assert_eq!(a.guard, b.guard);
    assert_eq!(a.common, b.common);
    let Some(c) = object(&format!("{BASE}.globl another\nanother:.long 0\n")) else {
        return;
    };
    let c = CoffObject::parse("three", &c).unwrap();
    assert_ne!(a.guard, parse(&c).unwrap().guard);
}
#[test]
fn weak_comdat_ordered_data_and_other_directives_cannot_borrow_the_proof() {
    for source in [
        ".weak alternative\n",
        ".section .CRT$XCU,\"dr\"\n.quad anchor\n",
        ".section .text$helper,\"xr\",discard,helper\n.globl helper\nhelper:ret\n",
        ".section .drectve,\"yn\"\n.ascii \" /alternatename:a=b\"\n",
    ] {
        let Some(bytes) = object(&format!("{BASE}{source}")) else {
            return;
        };
        let object = CoffObject::parse("guarded", &bytes).unwrap();
        assert!(parse(&object).is_none(), "{source}");
    }
}

#[test]
fn command_line_carriers_freeze_their_entire_policy_and_other_inputs_cannot_borrow_it() {
    let Some(a) = object(".section .drectve,\"yn\"\n.ascii \" /merge:.bss=.text\"\n") else {
        return;
    };
    let Some(b) = object(".section .drectve,\"yn\"\n.ascii \" /merge:.bss=.data\"\n") else {
        return;
    };
    let first = CoffObject::parse("<command line>", &a).unwrap();
    let second = CoffObject::parse("<command line>", &b).unwrap();
    assert_ne!(parse(&first).unwrap().guard, parse(&second).unwrap().guard);
    assert!(parse(&CoffObject::parse("real.obj", &a).unwrap()).is_none());
}

#[test]
fn empty_ordered_sections_public_boundaries_and_private_section_references_do_not_commute() {
    for source in [
        ".section .CRT$XCU,\"dr\"\n",
        ".section .tls,\"dw\"\n",
        ".data\n.globl end\nend:\n",
        ".section .empty,\"dr\"\n.globl start\nstart:\n",
        ".data\nlocal:.long 1\n.quad local\n",
    ] {
        let Some(bytes) = object(&format!("{BASE}{source}")) else {
            return;
        };
        assert!(
            parse(&CoffObject::parse("guarded", &bytes).unwrap()).is_none(),
            "{source}"
        );
    }
}

#[test]
fn selection_dependencies_preserve_reference_order_but_ignore_storage_sizes() {
    use super::dependencies;
    let facts = |source: &str| {
        let bytes = object(source)?;
        Some(dependencies(&CoffObject::parse("input", &bytes).unwrap()))
    };
    let Some(first) = facts(".data\n.quad first,second\n") else {
        return;
    };
    assert_ne!(Some(first), facts(".data\n.quad second,first\n"));
    assert_eq!(
        facts(".comm value,16,2\n"),
        facts(".comm value,32,2\n.section .drectve,\"yn\"\n.ascii \" /ALIGNCOMM:value,10\"\n")
    );
    assert_eq!(
        facts(BASE),
        facts(".data\n.globl anchor\nanchor:.long 99\n")
    );
}

#[test]
fn native_order_scope_leaves_functions_unwind_and_pdb_to_their_existing_proofs() {
    for (source, expected) in [
        (
            ".section .text$helper,\"xr\",discard,helper\n.globl helper\nhelper:ret\n",
            true,
        ),
        (".section .pdata,\"dr\"\n.long 0,0,0\n", true),
        (".section .debug$S,\"dr\"\n.long 0\n", true),
        (".weak alternative\n", true),
        (".section .CRT$XCU,\"dr\"\n.quad anchor\n", false),
        (".section .tls,\"dw\"\n.long 0\n", false),
        (".section .data$values,\"dw\"\n.long 0\n", false),
        (
            ".section .drectve,\"yn\"\n.ascii \" /alternatename:a=b\"\n",
            false,
        ),
    ] {
        let Some(bytes) = object(&format!("{BASE}{source}")) else {
            return;
        };
        assert_eq!(
            native_order_independent(&CoffObject::parse("input.obj", &bytes).unwrap()),
            expected,
            "{source}"
        );
    }
}
