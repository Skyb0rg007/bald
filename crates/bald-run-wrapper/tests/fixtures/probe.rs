//! Standalone Rust caller exercising the shim's libc ABI without a C compiler.

use std::ffi::{CString, c_char, c_int, c_void};
use std::ptr;

unsafe extern "C" {
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
    -> c_int;
    fn execvpe(
        path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn execvp(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn execl(path: *const c_char, arg0: *const c_char, ...) -> c_int;
    fn execlp(path: *const c_char, arg0: *const c_char, ...) -> c_int;
    fn execle(path: *const c_char, arg0: *const c_char, ...) -> c_int;
    fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        actions: *const c_void,
        attr: *const c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn posix_spawnp(
        pid: *mut c_int,
        path: *const c_char,
        actions: *const c_void,
        attr: *const c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn __errno_location() -> *mut c_int;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args[0] == "receiver" {
        assert_eq!(std::env::args().next().unwrap(), "custom-argv0");
        println!(
            "{}|{}",
            args.join("|"),
            std::env::var("WRAPPER_TEST_ENV").unwrap()
        );
        return;
    }
    let path = CString::new(args[1].as_bytes()).unwrap();
    let words = [
        c"custom-argv0",
        c"receiver",
        c"a",
        c"b",
        c"c",
        c"d",
        c"e",
        c"f",
        c"g",
        c"h",
        c"i",
        c"j",
    ];
    let mut argv: Vec<*const c_char> = words.iter().map(|word| word.as_ptr()).collect();
    argv.push(ptr::null());
    let envp = [c"WRAPPER_TEST_ENV=explicit".as_ptr(), ptr::null()];

    // Enough arguments to exercise both register and stack portions of VaList.
    macro_rules! call_variadic {
        ($function:ident) => {
            $function(
                path.as_ptr(),
                words[0].as_ptr(),
                words[1].as_ptr(),
                words[2].as_ptr(),
                words[3].as_ptr(),
                words[4].as_ptr(),
                words[5].as_ptr(),
                words[6].as_ptr(),
                words[7].as_ptr(),
                words[8].as_ptr(),
                words[9].as_ptr(),
                words[10].as_ptr(),
                words[11].as_ptr(),
                ptr::null::<c_char>(),
            )
        };
    }

    // SAFETY: the arrays are NUL-terminated and every variadic argument has the
    // pointer type required by libc. Null spawn objects request default behavior.
    unsafe {
        let result = match args[0].as_str() {
            "execve" => execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()),
            "execvpe" => execvpe(path.as_ptr(), argv.as_ptr(), envp.as_ptr()),
            "execv" => execv(path.as_ptr(), argv.as_ptr()),
            "execvp" => execvp(path.as_ptr(), argv.as_ptr()),
            "execl" => call_variadic!(execl),
            "execlp" => call_variadic!(execlp),
            "execl-empty" => execl(path.as_ptr(), words[0].as_ptr(), ptr::null::<c_char>()),
            "execle" => execle(
                path.as_ptr(),
                words[0].as_ptr(),
                words[1].as_ptr(),
                words[2].as_ptr(),
                words[3].as_ptr(),
                words[4].as_ptr(),
                words[5].as_ptr(),
                words[6].as_ptr(),
                words[7].as_ptr(),
                words[8].as_ptr(),
                words[9].as_ptr(),
                words[10].as_ptr(),
                words[11].as_ptr(),
                ptr::null::<c_char>(),
                envp.as_ptr(),
            ),
            "posix_spawn" | "posix_spawnp" => {
                let mut pid = 0;
                let spawn = if args[0] == "posix_spawn" {
                    posix_spawn
                } else {
                    posix_spawnp
                };
                let error = spawn(
                    &mut pid,
                    path.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                );
                assert_eq!(error, 0);
                let mut status = 0;
                assert_eq!(waitpid(pid, &mut status, 0), pid);
                assert_eq!(status, 0);
                return;
            }
            other => panic!("unknown mode {other}"),
        };
        let error = *__errno_location();
        assert_eq!(result, -1);
        println!("errno={error}");
    }
}
