//! Early exit without fork: the first process re-runs this command as a
//! worker and waits. The worker links; once the outputs are published it
//! sends one byte and lets go of the caller's standard handles, and the
//! first process exits at once. The worker's teardown (the kernel freeing
//! a large link's committed memory takes seconds) is off the build's path.
//!
//! The worker is told by [`WORKER`]: the inherited pipe handle, the
//! first process's ID and the caller's standard handles it inherited. A worker whose first process dies before the link
//! completes (a cancelled build) stops too, clearing its working files.
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};

/// `<pipe handle>:<first process ID>:<caller's handles, comma-separated>`,
/// set for the worker only.
const WORKER: &str = bald_env::Var::InternalEarlyExitWorker.name();

/// Set once the first process has been released: its exit no longer stops
/// the worker.
static RELEASED: AtomicBool = AtomicBool::new(false);

/// In the first process: run the worker and exit with it, or as soon as it
/// reports the link complete. In the worker: the handle to report on.
/// `None` links in this process (spawning failed, or an older parent).
pub fn early_exit(output: &Path, worth: bool) -> Option<i32> {
    if let Some(value) = bald_env::get(bald_env::Var::InternalEarlyExitWorker) {
        // SAFETY: the CLI calls this before it starts any thread, so no
        // other thread reads the environment; nested tools must not see it.
        unsafe { bald_env::remove(bald_env::Var::InternalEarlyExitWorker) };
        return worker(value.to_str()?, output);
    }
    if worth { first(output) } else { None }
}

fn worker(value: &str, output: &Path) -> Option<i32> {
    let mut fields = value.split(':');
    let (handle, parent) = (fields.next()?, fields.next()?);
    let (handle, parent): (usize, u32) = (handle.parse().ok()?, parent.parse().ok()?);
    // The caller's own standard handles came along with every inheritable
    // handle of the first process, beside the copies this process uses as
    // its standard output and error. A caller reading its pipes to their
    // end would wait for this process to exit: close those copies now.
    let ours = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| unsafe { GetStdHandle(which) } as usize);
    for caller in fields.next().unwrap_or("").split(',').filter_map(|h| h.parse::<usize>().ok()) {
        if caller != 0 && caller != handle && !ours.contains(&caller) {
            // SAFETY: an inherited handle is at the value it had in the first
            // process, which only passes values it holds inheritable.
            unsafe { CloseHandle(caller as HANDLE) };
        }
    }
    // SAFETY: plain Win32 calls on a process ID; a null result is checked.
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent) };
    if process.is_null() {
        // The first process is already gone: nobody waits for this link.
        std::process::exit(1);
    }
    let (process, output) = (process as usize, output.to_path_buf());
    std::thread::spawn(move || {
        // SAFETY: the handle stays open for this thread's lifetime.
        unsafe { WaitForSingleObject(process as HANDLE, INFINITE) };
        if !RELEASED.load(Ordering::Acquire) {
            bald_output_stage::clear_leftovers(&output, std::process::id());
            std::process::exit(1);
        }
    });
    i32::try_from(handle).ok()
}

fn first(output: &Path) -> Option<i32> {
    let program = std::env::current_exe().ok()?;
    let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    let inherit = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: out-pointers to locals; the read end is made private below.
    if unsafe { CreatePipe(&mut read, &mut write, &inherit, 0) } == 0 {
        return None;
    }
    // SAFETY: `read` is a valid handle just created.
    unsafe { SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0) };
    // The caller's standard output and error, when the worker inherits them
    // as they are: spawning gives it copies of its own to write to.
    let mut callers: Vec<usize> = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        .into_iter()
        .filter_map(|which| {
            // SAFETY: a query of this process's standard handle and its flags.
            let handle = unsafe { GetStdHandle(which) };
            let mut flags = 0u32;
            (!handle.is_null()
                && handle != INVALID_HANDLE_VALUE
                && unsafe { GetHandleInformation(handle, &mut flags) } != 0
                && flags & HANDLE_FLAG_INHERIT != 0)
                .then_some(handle as usize)
        })
        .collect();
    callers.dedup();
    let callers: Vec<String> = callers.iter().map(usize::to_string).collect();
    let spawned = std::process::Command::new(&program)
        .args(std::env::args_os().skip(1))
        .env(WORKER, format!("{}:{}:{}", write as usize, std::process::id(), callers.join(",")))
        .spawn();
    // SAFETY: only the worker holds the write end from here on.
    unsafe { CloseHandle(write) };
    let Ok(mut child) = spawned else {
        // SAFETY: `read` is ours and no longer used.
        unsafe { CloseHandle(read) };
        return None;
    };
    let mut byte = 0u8;
    let mut read_bytes = 0u32;
    // SAFETY: one byte into a local; EOF or a broken pipe ends the wait.
    let reported = unsafe { ReadFile(read, (&raw mut byte).cast(), 1, &mut read_bytes, std::ptr::null_mut()) };
    if reported != 0 && read_bytes == 1 {
        // The outputs are published and the worker no longer writes to the
        // caller's console or pipes.
        std::process::exit(0);
    }
    let status = child.wait().ok().and_then(|status| status.code()).unwrap_or(1);
    // A worker killed outright leaves its working files behind.
    if status != 0 && status as u32 >= 0xC000_0000 {
        bald_output_stage::clear_leftovers(output, child.id());
    }
    std::process::exit(status);
}

/// In the worker, after the outputs are published: release the first
/// process, then hand the standard output and error the caller reads back
/// to it, so a build reading them to their end is not kept waiting.
pub fn notify(handle: i32) -> std::io::Result<()> {
    use std::io::Write as _;
    std::io::stdout().flush()?;
    std::io::stderr().flush()?;
    RELEASED.store(true, Ordering::Release);
    let byte = 1u8;
    let mut written = 0u32;
    let pipe = handle as usize as HANDLE;
    // SAFETY: the inherited write end, written once and closed.
    let ok = unsafe { WriteFile(pipe, (&raw const byte).cast(), 1, &mut written, std::ptr::null_mut()) };
    let error = (ok == 0 || written != 1).then(std::io::Error::last_os_error);
    // SAFETY: as above.
    unsafe { CloseHandle(pipe) };
    if let Some(error) = error {
        return Err(error);
    }
    let null: Vec<u16> = "NUL\0".encode_utf16().collect();
    // Both before closing either: they are often one console or pipe handle,
    // and a closed value may be reused by the next handle opened.
    let mut old = Vec::new();
    for which in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: standard-handle swaps to a freshly opened NUL device.
        unsafe {
            let previous = GetStdHandle(which);
            let nul = CreateFileW(
                null.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if nul != INVALID_HANDLE_VALUE && SetStdHandle(which, nul) != 0 {
                old.push(previous as usize);
            }
        }
    }
    old.sort_unstable();
    old.dedup();
    for previous in old {
        let previous = previous as HANDLE;
        if !previous.is_null() && previous != INVALID_HANDLE_VALUE {
            // SAFETY: no longer installed anywhere in this process.
            unsafe { CloseHandle(previous) };
        }
    }
    Ok(())
}
