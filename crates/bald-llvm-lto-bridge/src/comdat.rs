//! Select rejected IR bodies and isolate private names before LLVM mutation.
use crate::{Bytes, native};
use std::{collections::BTreeSet, ffi::c_void};
type Mutate = unsafe extern "C" fn(*mut c_void, Bytes);
pub(crate) type Rewrite =
    unsafe extern "C" fn(*mut c_void, usize, Bytes, Bytes, u32, *mut c_void, Mutate) -> u32;

#[derive(Default)]
pub(crate) struct Policy {
    rejected: BTreeSet<(usize, Vec<u8>)>,
}
impl Policy {
    pub fn add(&mut self, rejected: &[(usize, Vec<u8>)]) {
        self.rejected.extend(rejected.iter().cloned());
    }
    pub fn modules(&self) -> BTreeSet<usize> {
        self.rejected.iter().map(|(module, _)| *module).collect()
    }
    pub fn annotate(&self, files: &mut [native::File<'_>]) {
        for (module, file) in files.iter_mut().enumerate() {
            for group in &mut file.groups {
                if self.rejected.contains(&(module, group.name.to_vec())) {
                    group.flags |= 2;
                }
            }
        }
    }
    fn replacement(
        &self,
        module: usize,
        group: &[u8],
        name: &[u8],
        local: bool,
    ) -> Option<Vec<u8>> {
        if !self.rejected.contains(&(module, group.to_vec())) {
            return None;
        }
        // A discarded private associate must not bind to a same-named local in
        // another input after conversion to a declaration. Preserve raw bytes.
        Some(if local {
            [format!("__bald_discarded_{module}.").as_bytes(), name].concat()
        } else {
            vec![]
        })
    }
}
pub(crate) unsafe extern "C" fn rewrite(
    context: *mut c_void,
    module: usize,
    group: Bytes,
    name: Bytes,
    local: u32,
    value: *mut c_void,
    mutate: Mutate,
) -> u32 {
    // SAFETY: LLVM retains the policy, strings and value through this callback.
    // The value is used only once: mutation can erase it and invalidate its name.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let policy = unsafe { &*context.cast::<Policy>() };
        let replacement =
            unsafe { policy.replacement(module, group.slice(), name.slice(), local != 0) };
        if let Some(name) = replacement {
            unsafe { mutate(value, name.as_slice().into()) };
        }
    }));
    u32::from(result.is_err())
}

#[cfg(test)]
#[path = "../tests/support/comdat.rs"]
mod tests;
