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

#[test]
fn dense_namespace_order_is_canonical_and_duplicate_public_names_still_fail() {
    let make = |reverse: bool| {
        let indices: Vec<_> = if reverse {
            (0..2048).rev().collect()
        } else {
            (0..2048).collect()
        };
        let mut source = String::from(".data\n");
        for index in indices {
            source.push_str(&format!(
                ".globl item_{index}\nitem_{index}:.long {index}\n"
            ));
        }
        object(&source)
    };
    let (Some(a), Some(b)) = (make(false), make(true)) else {
        return;
    };
    let a = parse(&CoffObject::parse("one", &a).unwrap()).unwrap();
    let b = parse(&CoffObject::parse("two", &b).unwrap()).unwrap();
    assert_eq!(a.strong.len(), 2048);
    assert_eq!(a.strong, b.strong);
    assert_eq!(a.guard, b.guard);

    let Some(mut bytes) = object(".data\n.globl one,two\none:.long 1\ntwo:.long 2\n") else {
        return;
    };
    let two = CoffObject::parse("duplicate", &bytes)
        .unwrap()
        .symbols
        .iter()
        .position(|symbol| {
            symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && symbol.value == 4
        })
        .unwrap();
    let table = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let at = table + two * 18;
    assert_eq!(&bytes[at..at + 8], b"two\0\0\0\0\0");
    bytes[at..at + 8].copy_from_slice(b"one\0\0\0\0\0");
    assert!(parse(&CoffObject::parse("duplicate", &bytes).unwrap()).is_none());
}

#[test]
fn packed_dependencies_distinguish_definition_kinds_and_every_type_bit() {
    use super::dependencies;
    let mut seen = Vec::new();
    for source in [
        BASE,
        ".data\n.quad anchor\n",
        ".comm anchor,16,2\n",
        ".globl anchor\n.set anchor,7\n",
        ".weak anchor\n",
    ] {
        let Some(bytes) = object(source) else {
            return;
        };
        let digest = dependencies(&CoffObject::parse("input", &bytes).unwrap());
        assert!(
            !seen.contains(&digest),
            "lost definition-kind information: {source}"
        );
        seen.push(digest);
    }
    let Some(mut bytes) = object(BASE) else {
        return;
    };
    let object = CoffObject::parse("input", &bytes).unwrap();
    let baseline = dependencies(&object);
    let symbol = object
        .symbols
        .iter()
        .position(|symbol| symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL)
        .unwrap();
    let table = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    for bit in 0..16 {
        bytes[table + symbol * 18 + 14..table + symbol * 18 + 16]
            .copy_from_slice(&(1u16 << bit).to_le_bytes());
        assert_ne!(
            dependencies(&CoffObject::parse("input", &bytes).unwrap()),
            baseline,
            "lost symbol type bit {bit}"
        );
    }
}

#[test]
fn shared_names_exhaust_raw_definitions_before_borrowing_their_owner_witness() {
    use bald_pe_incr_model::Resolved;
    use bald_pe_incr_names::{Entry, Names};
    let Some(bytes) = object(&format!("{BASE}.globl second\nsecond:.long 2\n")) else {
        return;
    };
    let objects = [CoffObject::parse("one", &bytes).unwrap()];
    let expected = parse(&objects[0]).unwrap();
    let make = |skip, owner| {
        Names::record(expected.strong.iter().skip(skip).map(|key| Entry {
            key: *key,
            resolved: Resolved::Defined { rva: 1, out: 0 },
            owner: Some(owner),
        }))
    };
    let actual = super::shared::scopes(&objects, &make(0, 0)).unwrap();
    let actual = actual[0].as_ref().unwrap();
    assert!(actual.strong.is_empty());
    assert_eq!(actual.common, expected.common);
    let mut names = make(0, 0);
    assert!(names.mark_owners_strong(|owner| owner == 0));
    assert_eq!(
        super::shared::guard(&objects[0], &expected, &names, 0),
        Some(actual.guard)
    );
    assert_eq!(
        super::shared::guard(&objects[0], &expected, &names, 1),
        None
    );
    let other = object(&format!("{BASE}.globl third\nthird:.long 3\n")).unwrap();
    let other = CoffObject::parse("one", &other).unwrap();
    let other_scope = parse(&other).unwrap();
    assert_eq!(other_scope.strong.len(), expected.strong.len());
    assert_eq!(super::shared::guard(&other, &other_scope, &names, 0), None);
    let fewer = object(BASE).unwrap();
    let fewer = CoffObject::parse("one", &fewer).unwrap();
    assert_ne!(
        super::shared::guard(&fewer, &parse(&fewer).unwrap(), &names, 0),
        Some(actual.guard)
    );
    let common = object(&format!(
        "{BASE}.globl second\nsecond:.long 2\n.comm common,16,2\n"
    ))
    .unwrap();
    let common = CoffObject::parse("one", &common).unwrap();
    let common_scope = parse(&common).unwrap();
    assert_eq!(
        super::shared::guard(&common, &common_scope, &names, 0),
        Some(actual.guard)
    );
    assert!(!names.strong(common_scope.common[0]));
    assert!(super::shared::scopes(&objects, &make(1, 0)).is_none());
    assert!(super::shared::scopes(&objects, &make(0, 1)).is_none());
    for suffix in [".comm c,16,2\n", ".weak w\n", ".globl abs\nabs=7\n"] {
        let bytes = object(&format!("{BASE}{suffix}")).unwrap();
        let objects = [CoffObject::parse("one", &bytes).unwrap()];
        assert!(super::shared::scopes(&objects, &make(0, 0)).is_none());
    }
}

#[test]
fn shared_command_line_witness_keeps_complete_policy_and_body_bytes() {
    use bald_pe_incr_model::Resolved;
    use bald_pe_incr_names::{Entry, Names};
    let mut guards = Vec::new();
    for source in [
        format!("{BASE}.section .drectve,\"yn\"\n.ascii \" /ALIGNCOMM:x,2\"\n"),
        format!("{BASE}.section .drectve,\"yn\"\n.ascii \" /ALIGNCOMM:x,3\"\n"),
        ".data\n.globl anchor\nanchor:.long 2\n".to_owned(),
    ] {
        let Some(bytes) = object(&source) else {
            return;
        };
        let objects = [CoffObject::parse("<command line>", &bytes).unwrap()];
        let scope = parse(&objects[0]).unwrap();
        let mut names = Names::record(scope.strong.iter().map(|key| Entry {
            key: *key,
            resolved: Resolved::Defined { rva: 1, out: 0 },
            owner: Some(0),
        }));
        let shared = super::shared::scopes(&objects, &names).unwrap();
        assert!(names.mark_owners_strong(|_| true));
        let guard = shared[0].as_ref().unwrap().guard;
        assert_eq!(
            super::shared::guard(&objects[0], &scope, &names, 0),
            Some(guard)
        );
        assert!(!guards.contains(&guard));
        guards.push(guard);
    }
}
