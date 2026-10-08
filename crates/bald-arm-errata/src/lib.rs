//! GNU ld's opt-in 32-bit ARM erratum veneers: `--vfp11-denorm-fix` (ARM1136
//! VFP11 denormal antidependency) and `--fix-stm32l4xx-629360` (STM32L4xx
//! multiple loads). Each scan finds sites as `elf32-arm.c` does; a site
//! moves to a veneer that runs it (or its split form) and branches back.
#![no_std]
#![forbid(unsafe_code)]

pub mod stm32l4xx;
pub mod vfp11;
