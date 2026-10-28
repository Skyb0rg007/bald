//! RAII ownership of an opaque set of LLVM inputs. A compilation consumes it.
pub type Comdat = (Vec<u8>, Vec<Vec<u8>>);

use super::{Compiler, Output, abi, emit, native};
use anyhow::{Result, ensure};
use bald_lto_request::decode::Request;
use std::{ffi::c_void, marker::PhantomData, ptr::NonNull};

pub struct Inputs<'a> {
    compiler: &'a Compiler,
    policy: super::comdat::Policy,
    raw: NonNull<c_void>,
    pub files: Vec<native::File<'static>>,
    _bytes: PhantomData<&'a [u8]>,
}
impl Compiler {
    /// Descriptors are borrowed during creation; bitcode stays borrowed by Inputs.
    pub(super) fn inputs<'a>(
        &'a self,
        modules: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Result<Inputs<'a>> {
        let modules: Vec<_> = modules
            .into_iter()
            .map(|(identifier, bytes)| abi::ModuleInput {
                identifier: identifier.into(),
                bytes: bytes.into(),
            })
            .collect();
        let mut output = Output::default();
        // SAFETY: descriptors live through the call; Inputs retains the library
        // and the borrow of every bitcode buffer until LLVM releases them.
        let raw = unsafe { (self.create)(modules.as_ptr(), modules.len(), output.context(), emit) };
        let inputs = NonNull::new(raw).map(|raw| Inputs {
            compiler: self,
            policy: Default::default(),
            raw,
            files: vec![],
            _bytes: PhantomData,
        });
        output.check(u32::from(inputs.is_none()))?;
        let mut inputs = inputs.unwrap();
        inputs.refresh()?;
        Ok(inputs)
    }
}
impl Inputs<'_> {
    fn refresh(&mut self) -> Result<()> {
        let mut output = Output::default();
        // SAFETY: the live handle has not been consumed; callback copies metadata.
        let status =
            unsafe { (self.compiler.inspect)(self.raw.as_ptr(), output.context(), abi::snapshot) };
        output.check(status)?;
        self.files = output.files;
        self.policy.annotate(&mut self.files);
        Ok(())
    }
    pub fn discard(&mut self, rejected: &[(usize, Vec<u8>)]) -> Result<()> {
        ensure!(
            rejected
                .iter()
                .all(|(module, _)| *module < self.files.len()),
            "invalid COMDAT module"
        );
        self.policy.add(rejected);
        for module in self.policy.modules() {
            let mut output = Output::default();
            // SAFETY: Rust owns the valid module index, policy and LLVM inputs.
            // Rewriting is synchronous; callbacks retain no pointers.
            let status = unsafe {
                (self.compiler.discard)(
                    self.raw.as_ptr(),
                    module,
                    output.context(),
                    emit,
                    (&mut self.policy as *mut super::comdat::Policy).cast(),
                    super::comdat::rewrite,
                )
            };
            output.check(status)?;
        }
        self.refresh()
    }
    pub fn compile(self, request: &Request<'_>, resolutions: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
        // All resolution lookup and validation happen in Rust before this call.
        ensure!(
            resolutions.len() == self.files.len(),
            "LTO resolution module count mismatch"
        );
        ensure!(
            resolutions
                .iter()
                .zip(&self.files)
                .all(|(bits, file)| bits.len() == file.symbols.len()
                    && bits.iter().all(|&b| b <= 31)),
            "invalid LTO ordered resolutions"
        );
        let storage = abi::RequestStorage::new(request, resolutions);
        let mut output = Output {
            linked: super::outputs::linked_file(request.strings[1])?,
            ..Default::default()
        };
        // SAFETY: request descriptors and buffers remain live for the call; self
        // is consumed so partially moved LLVM inputs cannot be inspected/reused.
        let status = unsafe {
            (self.compiler.run)(
                &storage.raw,
                self.raw.as_ptr(),
                output.context(),
                emit,
                super::emit_object,
            )
        };
        output.check(status)?;
        super::outputs::save_macho_objects(request, &output.tasks)?;
        super::outputs::save_prelink(request, &output.tasks, &output.names)?;
        super::outputs::save_index_object(request, &output.tasks)?;
        super::outputs::finish(request, &output.indexed, || {
            let mut marker = Output::default();
            // SAFETY: the helper and callback context remain live for this call;
            // LLVM emits one serialized skip index and retains no Rust buffers.
            unsafe { (self.compiler.skip_index)(marker.context(), emit) };
            marker.check(0)?;
            ensure!(marker.objects.len() == 1, "missing LLVM skip index");
            Ok(marker.objects.pop().unwrap())
        })?;
        Ok(if request.settings[0] & bald_lto_request::INDEX_ONLY != 0 {
            vec![]
        } else if request.settings[0] & bald_lto_request::EMIT_ASM != 0 {
            // Each task's assembly after its module's name and a NUL, which
            // assembly text never holds.
            (output.tasks.into_iter())
                .map(|(task, text)| {
                    let name = output.names.get(&task).map_or(&[][..], Vec::as_slice);
                    [name, b"\0", &text].concat()
                })
                .collect()
        } else {
            output.tasks.into_values().collect()
        })
    }
}
impl Drop for Inputs<'_> {
    fn drop(&mut self) {
        // SAFETY: this is the sole owner and its Compiler/library is still live.
        unsafe { (self.compiler.destroy)(self.raw.as_ptr()) };
    }
}

impl Compiler {
    /// Read complete COMDAT membership, including strong group members.
    pub fn comdats(&self, modules: &[(&str, &[u8])]) -> Result<Vec<Vec<Comdat>>> {
        let _operation = bald_llvm_lto_core::runtime::operation()?;
        let inputs = self.inputs(
            modules
                .iter()
                .map(|(name, bytes)| (name.as_bytes(), *bytes)),
        )?;
        Ok(inputs
            .files
            .iter()
            .map(|file| {
                let mut groups: Vec<_> = file
                    .groups
                    .iter()
                    .map(|group| (group.name.to_vec(), vec![]))
                    .collect();
                for symbol in &file.symbols {
                    if symbol.comdat >= 0
                        && let Some((_, members)) = groups.get_mut(symbol.comdat as usize)
                    {
                        members.push(symbol.name.to_vec());
                    }
                }
                groups
            })
            .collect())
    }
}
