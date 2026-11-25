//! Whole-target ELF suites, one module per architecture or ABI variant.
//!
//! Each module holds the regression tests for one subject.

mod arm32;
mod big_endian_variants;
mod loongarch32;
mod loongarch64;
mod m68k;
mod ppc32;
mod ppc64be_elfv1;
mod ppc64be_elfv2;
mod ppc64le;
mod riscv32;
mod s390x;
mod sh4;
mod sparc64;
