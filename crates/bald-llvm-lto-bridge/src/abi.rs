//! Borrowed C layouts; must match worker/abi.h.
use super::{Bytes, Emit, Output, native};
use bald_lto_request::decode::Request;
use std::{ffi::c_void, marker::PhantomData};

#[repr(C)]
pub struct Array<T> {
    data: *const T,
    size: usize,
}
impl<T> From<&[T]> for Array<T> {
    fn from(values: &[T]) -> Self {
        Self {
            data: values.as_ptr(),
            size: values.len(),
        }
    }
}
impl<T> Array<T> {
    /// Caller guarantees a live, aligned array for the returned borrow.
    pub unsafe fn slice(&self) -> &[T] {
        if self.size == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.data, self.size) }
        }
    }
}
impl Bytes {
    /// Caller guarantees readable bytes for the returned borrow.
    pub unsafe fn slice(&self) -> &[u8] {
        if self.size == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.data.cast(), self.size) }
        }
    }
}
#[repr(C)]
pub struct ModuleInput {
    pub identifier: Bytes,
    pub bytes: Bytes,
}
#[repr(C)]
pub struct RunRequest {
    settings: [u32; 5],
    strings: [Bytes; bald_lto_request::STRING_COUNT],
    resolutions: Array<Bytes>,
}
/// Owns descriptor arrays while borrowing the decoded request and resolutions.
pub struct RequestStorage<'a> {
    pub raw: RunRequest,
    _resolutions: Vec<Bytes>,
    _borrow: PhantomData<&'a ()>,
}
impl<'a> RequestStorage<'a> {
    pub fn new(request: &'a Request<'a>, resolutions: &'a [Vec<u8>]) -> Self {
        let resolutions: Vec<Bytes> = resolutions.iter().map(|b| b.as_slice().into()).collect();
        Self {
            raw: RunRequest {
                settings: request.settings,
                strings: std::array::from_fn(|i| request.strings[i].into()),
                resolutions: resolutions.as_slice().into(),
            },
            _resolutions: resolutions,
            _borrow: PhantomData,
        }
    }
}
#[repr(C)]
pub struct Group {
    name: Bytes,
    flags: u32,
}
#[repr(C)]
pub struct Symbol {
    name: Bytes,
    common_size: u64,
    comdat: i64,
    flags: u32,
}
#[repr(C)]
pub struct File {
    groups: Array<Group>,
    symbols: Array<Symbol>,
}
pub type InspectCallback = unsafe extern "C" fn(*mut c_void, *const File, usize) -> u32;
pub type Create = unsafe extern "C" fn(*const ModuleInput, usize, *mut c_void, Emit) -> *mut c_void;
pub type Destroy = unsafe extern "C" fn(*mut c_void);
pub type Inspect = unsafe extern "C" fn(*const c_void, *mut c_void, InspectCallback) -> u32;
pub type Discard = unsafe extern "C" fn(
    *mut c_void,
    usize,
    *mut c_void,
    Emit,
    *mut c_void,
    super::comdat::Rewrite,
) -> u32;
pub type SkipIndex = unsafe extern "C" fn(*mut c_void, Emit);
pub type Run = unsafe extern "C" fn(
    *const RunRequest,
    *mut c_void,
    *mut c_void,
    Emit,
    super::EmitObject,
) -> u32;

pub unsafe extern "C" fn snapshot(context: *mut c_void, files: *const File, count: usize) -> u32 {
    // SAFETY: LLVM keeps the descriptors and their strings live for this callback.
    // Copy them so Rust can plan further calls after the callback returns.
    let output = unsafe { &mut *context.cast::<Output>() };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let files = if count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(files, count) }
        };
        output.files = files
            .iter()
            .map(|file| unsafe {
                native::File {
                    groups: file
                        .groups
                        .slice()
                        .iter()
                        .map(|g| native::Group {
                            name: g.name.slice().to_vec().into(),
                            flags: g.flags,
                        })
                        .collect(),
                    symbols: file
                        .symbols
                        .slice()
                        .iter()
                        .map(|s| native::Symbol {
                            name: s.name.slice().to_vec().into(),
                            common_size: s.common_size,
                            comdat: s.comdat,
                            flags: s.flags,
                        })
                        .collect(),
                }
            })
            .collect();
    }));
    if result.is_err() {
        output
            .error
            .extend_from_slice(b"LLVM metadata callback panicked");
        1
    } else {
        0
    }
}
