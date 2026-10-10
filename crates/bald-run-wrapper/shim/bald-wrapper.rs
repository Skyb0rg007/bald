//! LD_PRELOAD shim for `bald -run COMMAND...`, compiled directly by build.rs.
//!
//! Compiler drivers such as gcc's collect2 search for ld outside PATH. Wrap
//! every public exec/spawn entry point because libc's own wrappers can call
//! the kernel directly. Keep this library free of Rust runtime initialization.

#![cfg_attr(not(test), no_std)]
#![forbid(clippy::pub_use, clippy::wildcard_imports, clippy::enum_glob_use)]

use core::ffi::{CStr, VaList, c_char, c_int, c_void};
#[cfg(not(test))]
use core::panic::PanicInfo;
use core::ptr;

#[link(name = "c")]
unsafe extern "C" {
    static mut environ: *const *const c_char;
    fn getenv(name: *const c_char) -> *const c_char;
    fn dprintf(fd: c_int, format: *const c_char, ...) -> c_int;
    fn malloc(size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
    #[cfg_attr(all(test, target_os = "macos"), link_name = "__error")]
    fn __errno_location() -> *mut c_int;
    #[cfg(not(test))]
    fn abort() -> !;
}

#[link(name = "dl")]
unsafe extern "C" {
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    // SAFETY: abort has no preconditions and never returns across the C ABI.
    unsafe { abort() }
}

fn is_linker(path: &CStr) -> bool {
    let base = path.to_bytes().rsplit(|byte| *byte == b'/').next().unwrap();
    [
        b"ld".as_slice(),
        b"ld.bfd",
        b"ld.gold",
        b"ld.lld",
        b"ld.mold",
    ]
    .iter()
    .any(|name| {
        base == *name
            || base
                .strip_suffix(*name)
                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with(b"-"))
    })
}

unsafe fn substitute(call: &CStr, path: *const c_char) -> *const c_char {
    // SAFETY: exec/spawn callers supply a NUL-terminated path. getenv results
    // remain valid while the caller keeps its environment unchanged.
    unsafe {
        if !getenv(c"BALD_WRAPPER_DEBUG".as_ptr()).is_null() {
            dprintf(2, c"bald-wrapper.so: %s %s\n".as_ptr(), call.as_ptr(), path);
        }
        let bald = getenv(c"BALD_PATH".as_ptr());
        if !bald.is_null() && *bald != 0 && is_linker(CStr::from_ptr(path)) {
            bald
        } else {
            path
        }
    }
}

// Resolve the next definition rather than re-entering our exported wrapper.
// The concrete function type must match libc's symbol exactly. Spawn's opaque
// action/attribute objects are passed through untouched; pid_t is a Linux int.
macro_rules! forward {
    ($name:ident($path:ident: *const c_char $(, $arg:ident: $ty:ty)*)) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name($path: *const c_char, $($arg: $ty),*) -> c_int {
            // SAFETY: libc provides this symbol with the declared ABI, and all
            // pointers/objects are forwarded from its original caller.
            unsafe {
                let name = CStr::from_bytes_with_nul_unchecked(
                    concat!(stringify!($name), "\0").as_bytes(),
                );
                let symbol = dlsym(ptr::without_provenance_mut(usize::MAX), name.as_ptr());
                assert!(!symbol.is_null());
                let next: unsafe extern "C" fn(*const c_char, $($ty),*) -> c_int =
                    core::mem::transmute(symbol);
                next(substitute(name, $path), $($arg),*)
            }
        }
    };
}

forward!(execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char));
forward!(execvpe(file: *const c_char, argv: *const *const c_char, envp: *const *const c_char));

#[unsafe(no_mangle)]
unsafe extern "C" fn execv(path: *const c_char, argv: *const *const c_char) -> c_int {
    // SAFETY: forward the caller's arguments with libc's current environment.
    unsafe { execve(path, argv, environ) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int {
    // SAFETY: forward the caller's arguments with libc's current environment.
    unsafe { execvpe(file, argv, environ) }
}

struct Arguments(*mut *const c_char);

impl Arguments {
    unsafe fn collect(arg0: *const c_char, args: &mut VaList<'_>) -> Option<Self> {
        // SAFETY: the execl family receives pointer arguments terminated by a
        // null pointer. A cloned VaList counts them without consuming envp.
        unsafe {
            let mut count = 2usize; // arg0 and the terminating null pointer
            let mut cursor = args.clone();
            while !cursor.next_arg::<*const c_char>().is_null() {
                count = count.checked_add(1)?;
            }
            let bytes = count.checked_mul(size_of::<*const c_char>())?;
            let argv = malloc(bytes).cast::<*const c_char>();
            if argv.is_null() {
                return None;
            }
            argv.write(arg0);
            for index in 1..count {
                argv.add(index).write(args.next_arg::<*const c_char>());
            }
            Some(Self(argv))
        }
    }
}

impl Drop for Arguments {
    fn drop(&mut self) {
        // SAFETY: this owns the malloc allocation. Preserve errno from a failed
        // exec; successful exec replaces the process and never reaches Drop.
        unsafe {
            let error = *__errno_location();
            free(self.0.cast());
            *__errno_location() = error;
        }
    }
}

unsafe fn variadic_exec(
    path: *const c_char,
    arg0: *const c_char,
    mut args: VaList<'_>,
    search: bool,
    explicit_env: bool,
) -> c_int {
    // SAFETY: the exported execl family supplies the POSIX argument sequence;
    // execle additionally supplies envp immediately after the null sentinel.
    unsafe {
        let Some(argv) = Arguments::collect(arg0, &mut args) else {
            *__errno_location() = 12; // ENOMEM on Linux
            return -1;
        };
        let envp = if explicit_env {
            args.next_arg::<*const *const c_char>()
        } else {
            environ
        };
        if search {
            execvpe(path, argv.0, envp)
        } else {
            execve(path, argv.0, envp)
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn execl(path: *const c_char, arg0: *const c_char, args: ...) -> c_int {
    // SAFETY: the caller supplies the POSIX execl argument sequence.
    unsafe { variadic_exec(path, arg0, args, false, false) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn execlp(file: *const c_char, arg0: *const c_char, args: ...) -> c_int {
    // SAFETY: the caller supplies the POSIX execlp argument sequence.
    unsafe { variadic_exec(file, arg0, args, true, false) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn execle(path: *const c_char, arg0: *const c_char, args: ...) -> c_int {
    // SAFETY: the caller supplies the POSIX execle argument sequence and envp.
    unsafe { variadic_exec(path, arg0, args, false, true) }
}

// pid is the first argument in libc's spawn ABI, before the executable path.
macro_rules! spawn {
    ($name:ident) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name(
            pid: *mut c_int,
            path: *const c_char,
            actions: *const c_void,
            attr: *const c_void,
            argv: *const *const c_char,
            envp: *const *const c_char,
        ) -> c_int {
            // SAFETY: libc's symbol has this ABI; opaque objects and argument
            // arrays are forwarded exactly as the caller supplied them.
            unsafe {
                let name = CStr::from_bytes_with_nul_unchecked(
                    concat!(stringify!($name), "\0").as_bytes(),
                );
                let symbol = dlsym(ptr::without_provenance_mut(usize::MAX), name.as_ptr());
                assert!(!symbol.is_null());
                let next: unsafe extern "C" fn(
                    *mut c_int,
                    *const c_char,
                    *const c_void,
                    *const c_void,
                    *const *const c_char,
                    *const *const c_char,
                ) -> c_int = core::mem::transmute(symbol);
                next(pid, substitute(name, path), actions, attr, argv, envp)
            }
        }
    };
}

spawn!(posix_spawn);
spawn!(posix_spawnp);

#[cfg(test)]
mod tests {
    use super::{__errno_location, Arguments, is_linker};
    use core::ffi::{CStr, c_char, c_int};
    use core::ptr;

    #[test]
    fn linker_paths_require_exact_names_or_cross_prefixes() {
        for path in [c"ld", c"/usr/bin/ld.lld", c"riscv64-linux-gnu-ld.gold"] {
            assert!(is_linker(path));
        }
        for path in [c"old", c"-ld", c"ld.so", c"lld", c"/bin/gcc"] {
            assert!(!is_linker(path));
        }
    }

    unsafe extern "C" fn collect(count: usize, arg0: *const c_char, mut args: ...) -> c_int {
        // SAFETY: the test supplies count identical pointers, a null sentinel,
        // and a tail pointer standing in for execle's explicit environment.
        unsafe {
            let argv = Arguments::collect(arg0, &mut args).unwrap();
            for index in 0..count {
                assert_eq!(*argv.0.add(index), arg0);
            }
            assert!((*argv.0.add(count)).is_null());
            assert_eq!(CStr::from_ptr(args.next_arg::<*const c_char>()), c"tail");
            *__errno_location() = 70;
            drop(argv);
            *__errno_location()
        }
    }

    #[test]
    fn variadic_collection_leaves_the_environment_and_errno_intact() {
        let word = c"argument".as_ptr();
        let null = ptr::null::<c_char>();
        // SAFETY: pointers, the null sentinel and the tail match collect's ABI.
        unsafe {
            assert_eq!(collect(1, word, null, c"tail".as_ptr()), 70);
            assert_eq!(
                collect(
                    10,
                    word,
                    word,
                    word,
                    word,
                    word,
                    word,
                    word,
                    word,
                    word,
                    word,
                    null,
                    c"tail".as_ptr()
                ),
                70
            );
        }
    }
}
