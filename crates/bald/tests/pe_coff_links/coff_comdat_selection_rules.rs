//! COMDAT selection in raw and assembled COFF objects: size and content
//! rules, winners, locals and associative children of losing copies, and
//! eager archive members, against lld-link.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::le;
use bald_test_support_pe::coff_object::COMDAT;
use bald_test_support_pe::coff_object::DATA;
use bald_test_support_pe::coff_object::READ;
use bald_test_support_pe::coff_object::TEXT;
use bald_test_support_pe::coff_object::section;
use bald_test_support_pe::coff_object::section_aux;
use bald_test_support_pe::coff_object::sym;
use std::ffi::OsStr;
use std::path::PathBuf;

#[test]
fn mingw_comdat_sizes_must_match_their_declared_lengths() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    for selections in [[2, 3], [3, 2], [3, 3]] {
        for lengths in [[1, 2], [2, 2]] {
            let objects: Vec<_> = (0..2)
                .map(|i| {
                    let body = vec![0xc3; i + 1];
                    let symbols =
                        [sym(".text", 0, 1, 3).aux(section_aux(lengths[i], 0, selections[i])), sym("value", 0, 1, 2)];
                    f.object(&i.to_string(), &[section(".text", &body, TEXT | COMDAT, &[])], &symbols, 0x8664)
                })
                .collect();
            for linker in LINKERS {
                f.raw_link(linker, &[&entry, &objects[0], &objects[1]], &["-lldmingw"], lengths[0] == lengths[1]);
            }
        }
    }
}

#[test]
fn locals_of_a_losing_comdat_keep_the_contribution_they_name() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let small = f.object(
        "small",
        &[section(".text$code", b"\xc3\x90", TEXT | COMDAT, &[]), section(".rdata", &[0; 8], READ, &[(0, 3, 1)])],
        &[sym(".text$code", 0, 1, 3).aux(section_aux(2, 0, 6)), sym("leader", 0, 1, 2), sym("local", 0, 1, 3)],
        0x8664,
    );
    let large = f.object(
        "large",
        &[section(".text$code", b"\xc3\x90\x90\x90", TEXT | COMDAT, &[])],
        &[sym(".text$code", 0, 1, 3).aux(section_aux(4, 0, 6)), sym("leader", 0, 1, 2)],
        0x8664,
    );
    // Separate reference section: verify both pointers in one image.
    let reference =
        f.object("leader-ref", &[section(".data", &[0; 8], DATA, &[(0, 0, 1)])], &[sym("leader", 0, 0, 2)], 0x8664);
    for large_first in [false, true] {
        for icf in ["/opt:ref,icf", "/opt:ref,noicf"] {
            let order = if large_first { [&large, &small] } else { [&small, &large] };
            let inputs = [&entry, order[0], order[1], &reference];
            for linker in LINKERS {
                // A displaced earlier winner retains its local identity;
                // a copy that lost when read has no local contribution.
                if large_first {
                    f.raw_fails(linker, &inputs, &[icf]);
                    continue;
                }
                let image = f.raw(linker, &inputs, &[icf]);
                let leader = le(&image.section(b".data")[..8]);
                assert_ne!(image.pointer(), leader, "{icf} {linker:?}");
                // The local pointer addresses the earlier contribution,
                // while the global reference binds the final winner.
                let at = image.pointer().checked_sub(image.address(b".text")).unwrap() as usize;
                assert_eq!(image.section(b".text")[at], 0xc3, "{icf} {linker:?}");
            }
        }
    }
}

/// A COMDAT declaring `length` bytes whose leader sits `leader` bytes in,
/// with a local `inside` at `local` referenced from `.rdata` when given.
fn offset_member(
    f: &Fixture,
    name: &str,
    body: &[u8],
    length: u32,
    selection: u8,
    leader: u32,
    local: Option<u32>,
) -> PathBuf {
    let mut sections = vec![section(".text$c", body, TEXT | COMDAT, &[])];
    let mut symbols = vec![sym(".text$c", 0, 1, 3).aux(section_aux(length, 0, selection)), sym("leader", leader, 1, 2)];
    if let Some(local) = local {
        sections.push(section(".rdata", &[0; 8], READ, &[(0, 3, 1)]));
        symbols.push(sym("inside", local, 1, 3));
    }
    f.object(name, &sections, &symbols, 0x8664)
}

#[test]
fn nonzero_leaders_address_their_selected_extent() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    for local in [0, 1, 3, 4, 5] {
        for reverse in [false, true] {
            let small = offset_member(&f, "small-offset", b"ABCD", 4, 6, 2, Some(local));
            let large = offset_member(&f, "large-offset", b"uvwxyz", 6, 6, 1, None);
            let inputs = if reverse { [&entry, &large, &small] } else { [&entry, &small, &large] };
            if reverse {
                for linker in LINKERS {
                    f.raw_fails(linker, &inputs, &[]);
                }
            } else {
                let [image, oracle] = [Linker::Bald, Linker::Lld].map(|linker| f.raw(linker, &inputs, &[]));
                let at = (image.pointer() - image.address(b".text")) as usize;
                let expected = (oracle.pointer() - oracle.address(b".text")) as usize;
                assert_eq!(at, expected, "{local}");
                assert_eq!(image.section(b".text")[at], oracle.section(b".text")[expected], "{local}");
            }
            // Change selected storage to a smaller winner: interior offset
            // at its end cannot borrow padding from another contribution.
            // ANY selection must agree in both copies.
            let winner = offset_member(&f, "first-winner", b"XY", 2, 2, 1, None);
            let loser = offset_member(&f, "loser-offset", b"abcdef", 2, 2, 2, Some(local));
            for linker in LINKERS {
                f.raw_fails(linker, &[&entry, &winner, &loser], &[]);
            }
        }
    }
}

/// The loser has the same section number, but is a different owner.
/// Deliberately reject instead of inventing a child redirection.
#[test]
fn associative_losers_are_not_redirected_by_section_number() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    for (target, addend) in [(3u32, 1u64), (5, 0)] {
        let objects: Vec<_> = [("winner", &b"WINNER"[..], false), ("loser", b"padLOSER", true)]
            .into_iter()
            .map(|(name, body, reference)| {
                let mut sections =
                    vec![section(".text$c", b"\xc3", TEXT | COMDAT, &[]), section(".data$c", body, DATA | COMDAT, &[])];
                if reference {
                    sections.push(section(".rdata", &addend.to_le_bytes(), READ, &[(0, target, 1)]));
                }
                let symbols = [
                    sym(".text$c", 0, 1, 3).aux(section_aux(0, 0, 2)),
                    sym("owner", 0, 1, 2),
                    sym(".data$c", 0, 2, 3).aux(section_aux(0, 1, 5)),
                    sym("inside", 1, 2, 3).aux(vec![0; 18]),
                ];
                f.object(name, &sections, &symbols, 0x8664)
            })
            .collect();
        f.raw_fails(Linker::Bald, &[&entry, &objects[0], &objects[1]], &[]);
        let image = f.raw(Linker::Bald, &[&entry, &objects[1], &objects[0]], &[]);
        let at = (image.pointer() - image.address(b".data")) as usize;
        assert_eq!(&image.section(b".data")[at..at + 2], b"ad", "{target}");
    }
}

#[test]
fn selection_kinds_pick_their_winner_fresh_and_warm() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    f.cache = Some(f.path("bald.exe.cache"));
    let entry = f.raw_entry();
    let reference = f.raw_reference("winner", 0x8664, 0, 1, 8);
    for selection in [1u8, 2, 3, 4, 6] {
        for bodies in [[&b"\x11"[..], b"\x11"], [b"\x11", b"\x22"], [b"\x11", b"\x22\x22"]] {
            for reverse in [false, true] {
                let objects: Vec<_> = bodies
                    .iter()
                    .enumerate()
                    .map(|(i, body)| {
                        let symbols = [
                            sym(".data", 0, 1, 3).aux(section_aux(body.len() as u32, 0, selection)),
                            sym("winner", 0, 1, 2),
                        ];
                        f.object(&i.to_string(), &[section(".data", body, DATA | COMDAT, &[])], &symbols, 0x8664)
                    })
                    .collect();
                let ordered = if reverse { [bodies[1], bodies[0]] } else { bodies };
                let inputs = if reverse { [&objects[1], &objects[0]] } else { [&objects[0], &objects[1]] };
                let success = selection != 1
                    && (![3, 4].contains(&selection) || bodies[0].len() == bodies[1].len())
                    && (selection != 4 || bodies[0] == bodies[1]);
                for linker in LINKERS {
                    let (image, _) =
                        f.raw_link(linker, &[&entry, &reference, inputs[0], inputs[1]], &["/incremental"], success);
                    let Some(image) = image else { continue };
                    let expected =
                        if selection == 6 && ordered[1].len() > ordered[0].len() { ordered[1] } else { ordered[0] };
                    let offset = (image.pointer() - image.address(b".data")) as usize;
                    let data = image.section(b".data");
                    assert_eq!(
                        &data[offset..offset + expected.len()],
                        expected,
                        "{selection} {bodies:?} {reverse} {linker:?}"
                    );
                }
            }
        }
    }
}

/// COFF EXACT_MATCH checks contribution bytes, not relocation identity.
#[test]
fn exact_match_ignores_relocation_targets() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let targets =
        f.object("targets", &[section(".data", b"AB", DATA, &[])], &[sym("a", 0, 1, 2), sym("b", 1, 1, 2)], 0x8664);
    let objects: Vec<_> = ["a", "b"]
        .iter()
        .enumerate()
        .map(|(i, target)| {
            let symbols =
                [sym(".rdata", 0, 1, 3).aux(section_aux(8, 0, 4)), sym("pointer", 0, 1, 2), sym(target, 0, 0, 2)];
            f.object(&format!("exact{i}"), &[section(".rdata", &[0; 8], READ | COMDAT, &[(0, 3, 1)])], &symbols, 0x8664)
        })
        .collect();
    for (order, expected) in [([&objects[0], &objects[1]], 0), ([&objects[1], &objects[0]], 1)] {
        for linker in LINKERS {
            let image = f.raw(linker, &[&entry, &targets, order[0], order[1]], &[]);
            assert_eq!(image.pointer() - image.address(b".data"), expected, "{linker:?}");
        }
    }
}

#[test]
fn whole_archive_comdat_members_obey_size_policies() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let table = [
        ("same_size", false, None),
        ("same_contents", false, None),
        ("largest", true, Some(73)),
        ("discard", true, None),
    ];
    for (policy, success, winner) in table {
        let objects: Vec<_> = [31, 73]
            .iter()
            .enumerate()
            .map(|(i, value)| {
                let tail = if i == 1 { ".long 0\n" } else { "" };
                let source = format!(".section .text$key,\"xr\",{policy},key\n.globl key\nkey:.long {value}\n{tail}");
                f.cc(&format!("size{i}"), &source, Arch::X64)
            })
            .collect();
        for reverse in [false, true] {
            let archive = f.path("selection.lib");
            let _ = std::fs::remove_file(&archive);
            let members = if reverse { [&objects[1], &objects[0]] } else { [&objects[0], &objects[1]] };
            f.tool(
                "llvm-ar",
                &[OsStr::new("rcs"), archive.as_os_str(), members[0].as_os_str(), members[1].as_os_str()],
            );
            let whole = format!("/wholearchive:{}", archive.display());
            for linker in LINKERS {
                let flags = [whole.as_str(), "/entry:key", "/opt:noref,noicf"];
                let (image, output) = f.try_link(linker, "size", &[] as &[&str], &flags);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(image.is_some(), success, "{policy} {reverse} {linker:?}: {stderr}");
                if let Some(image) = image {
                    let expected = winner.unwrap_or(if reverse { 73 } else { 31 });
                    assert_eq!(image.u32(image.entry), expected, "{policy} {reverse} {linker:?}");
                }
            }
        }
    }
}

/// EXACT_MATCH follows lld-link's byte policy; relocation identities alone
/// do not make equal raw section bytes conflict.
#[test]
fn equal_comdat_bytes_with_different_relocation_targets_keep_the_first() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.entry(Arch::X64, ".data\n.globl left,right\nleft:.long 11\nright:.long 22\n");
    for policy in ["discard", "same_contents", "largest"] {
        let objects: Vec<_> = ["left", "right"]
            .iter()
            .enumerate()
            .map(|(i, target)| {
                let source = format!(".section .rdata$key,\"dr\",{policy},key\n.globl key\nkey:.quad {target}\n");
                f.cc(&format!("rel{i}"), &source, Arch::X64)
            })
            .collect();
        for (reverse, expected) in [(false, 11), (true, 22)] {
            let ordered = if reverse { [&objects[1], &objects[0]] } else { [&objects[0], &objects[1]] };
            for linker in LINKERS {
                let (image, _) =
                    f.link(linker, "relocations", &[&entry, ordered[0], ordered[1]], &["/opt:noref,noicf"]);
                let pointer = le(&image.section(b".rdata")[..8]) - image.base;
                assert_eq!(image.u32(pointer as u32), expected, "{policy} {reverse} {linker:?}");
            }
        }
    }
}
