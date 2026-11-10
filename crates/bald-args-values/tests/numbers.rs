use std::path::{Path, PathBuf};

use bald_args_diagnostics::Diagnostics;
use bald_args_state::ZOptions;
use bald_args_values::{expand_sysroot_path, handle_z, parse_address, parse_c_u64, parse_macho_platform};

fn z(options: &[&str]) -> ZOptions {
    let diagnostics = Diagnostics::default();
    let mut z = ZOptions::default();
    for option in options {
        handle_z(&diagnostics, option, &mut z, false).unwrap();
    }
    z
}

#[test]
fn z_values_read_a_leading_zero_as_octal() {
    assert_eq!(z(&["stack-size=010"]).flags.stack_size, Some(8));
    assert_eq!(z(&["stack-size=0x10"]).flags.stack_size, Some(16));
    assert_eq!(z(&["stack-size=10"]).flags.stack_size, Some(10));
    assert_eq!(z(&["max-page-size=0200000"]).max_page_size, Some(0x1_0000));
    assert_eq!(z(&["common-page-size=010000"]).flags.common_page_size, Some(0x1000));
    let diagnostics = Diagnostics::default();
    for bad in ["stack-size=0x10junk", "stack-size=+", "max-page-size=-4096"] {
        assert!(handle_z(&diagnostics, bad, &mut ZOptions::default(), false).is_err(), "{bad}");
    }
}

#[test]
fn last_x86_isa_level_wins() {
    let level = z(&["x86-64-v3", "x86-64-v2"]).flags.cet.isa_level;
    assert_eq!(level, bald_elf_types::GNU_PROPERTY_X86_ISA_1_V2);
    let level = z(&["x86-64-v4", "x86-64-baseline"]).flags.cet.isa_level;
    assert_eq!(level, bald_elf_types::GNU_PROPERTY_X86_ISA_1_BASELINE);
}

#[test]
fn addresses_are_read_in_base_zero() {
    assert_eq!(parse_address("04000000").unwrap(), 0x10_0000);
    assert_eq!(parse_address("0x400000").unwrap(), 0x40_0000);
    assert_eq!(parse_address("4194304").unwrap(), 0x40_0000);
    assert_eq!(parse_address("0").unwrap(), 0);
    assert!(parse_address("0x").is_err());
    assert!(parse_address("09").is_err());
    assert!(parse_address("-1").is_err());
    assert_eq!(bald_args_pe_values::mingw::alignment("01000", "--file-alignment", false).unwrap(), 512);
    assert_eq!(parse_c_u64("0X1f"), Some(0x1f));
}

#[test]
fn pe_commit_may_exceed_reserve() {
    assert_eq!(bald_args_pe_values::mingw::size_pair("0x800,0x2000", "--stack", false).unwrap(), (0x800, Some(0x2000)));
    assert_eq!(bald_args_pe_values::mingw::size_pair("04000,010", "--heap", false).unwrap(), (0x800, Some(8)));
}

#[test]
fn sysroot_markers_are_dropped_or_concatenated_literally() {
    assert_eq!(expand_sysroot_path(Path::new("=dir"), None), PathBuf::from("dir"));
    assert_eq!(expand_sysroot_path(Path::new("=/usr/lib"), None), PathBuf::from("/usr/lib"));
    assert_eq!(expand_sysroot_path(Path::new("$SYSROOT/lib"), Some(Path::new("/sr"))), PathBuf::from("/sr/lib"));
    // GNU ld concatenates the sysroot and marker suffix without inserting a separator.
    assert_eq!(expand_sysroot_path(Path::new("=dir"), Some(Path::new("/sr"))), PathBuf::from("/srdir"));
    assert_eq!(expand_sysroot_path(Path::new("=/dir"), Some(Path::new("/sr"))), PathBuf::from("/sr/dir"));
    assert_eq!(expand_sysroot_path(Path::new("=dir"), Some(Path::new("/sr/"))), PathBuf::from("/sr/dir"));
    assert_eq!(expand_sysroot_path(Path::new("$SYSROOTdir"), Some(Path::new("/sr"))), PathBuf::from("/srdir"));
}

#[test]
fn macho_platforms_by_number() {
    assert_eq!(parse_macho_platform("1").unwrap(), 1);
    assert_eq!(parse_macho_platform("12").unwrap(), 12);
    assert_eq!(parse_macho_platform("ios").unwrap(), 2);
    assert!(parse_macho_platform("0").is_err());
    assert!(parse_macho_platform("13").is_err());
}
