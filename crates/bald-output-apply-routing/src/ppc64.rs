//! PowerPC64 call emission, shared independently of the main relocation dispatch.
use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_ppc64::field::{patch, read32, write32};
use bald_elf_ppc64::{Abi, CROR_15, CROR_31, NOP};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_ppc64_calls::Calls;

pub struct Call<'a, 'link> {
    pub obj: &'a ObjectFile<'link>,
    pub job: &'a Job,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub calls: &'a Calls<'a, 'link>,
}
impl Call<'_, '_> {
    #[inline]
    pub fn apply<A: Abi>(
        &self,
        dst: &mut [u8],
        rela: &Rela,
        sym: usize,
        values: (i64, i64),
        defined_here: impl Fn() -> bool,
        err: impl Fn(&str) -> anyhow::Error,
    ) -> Result<()> {
        let s = self;
        let (value, p) = values;
        let off = rela.r_offset as usize;
        let file = s.job.section.file().index();
        let mut value = value as u64;
        // ELFv1: the symbol is the callee's descriptor; branch to its code.
        if A::V1
            && let Some(code) = s.calls.code_address(file, s.obj, sym, rela.r_addend)?
        {
            value = code;
        }
        let Some(plan) = s.calls.plan(file, s.obj, rela, sym, value) else {
            return Err(err("names a function whose local entry is reserved (7)"));
        };
        // A weak function nobody defined: the call is guarded and never runs,
        // so branch to the call itself rather than fail a range check.
        let v = if plan.target == 0 && s.obj.symbols[sym].is_undef() {
            0
        } else if let Some(thunk) =
            (s.layout.veneer_route).get_at(p as u64, || (s.job.output.start() + off) as u64)
        {
            (thunk as i64).wrapping_sub(p)
        } else if plan.forced.is_some() {
            return Err(bald_error::internal(
                err("needs a thunk the layout did not plan").to_string(),
            ));
        } else {
            (plan.target as i64).wrapping_sub(p)
        };
        if !(-(1 << 25)..(1 << 25)).contains(&v) || v & 3 != 0 {
            return Err(err(&format!("branch is out of range: {v:#x}")));
        }
        patch::<A>(dst, off, 0x03ff_fffc, v as u32);
        if !plan.restore_r2 {
            return Ok(());
        }
        let next = (off + 8 <= dst.len()).then(|| read32::<A>(dst, off + 4));
        match next {
            // The `nop` compilers leave, and the `cror`s older ones did.
            Some(NOP | CROR_15 | CROR_31) => write32::<A>(dst, off + 4, A::RESTORE_R2),
            Some(next) if next == A::RESTORE_R2 => {}
            // A tail call (`b`) has no slot and needs none: the stub saved the
            // r2 its caller's caller will reload.
            _ if read32::<A>(dst, off) & 1 == 0 => {}
            // Older GCCs call a function recursively without a `nop` even when
            // it is preemptible; like lld, allow it in the file defining it.
            _ if defined_here() => {}
            _ => {
                return Err(err(
                    "is a call that lacks a `nop` after it, so can't restore the TOC \
                 pointer (r2) the call's stub saves",
                ));
            }
        }
        Ok(())
    }
}
