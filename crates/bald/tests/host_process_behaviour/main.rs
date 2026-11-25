//! bald run inside a host process or as one: the library API, signals, umask, allocator startup, exit paths and file names.
//!
//! Each module holds the regression tests for one subject.

mod allocator_startup;
mod embedded_library_api;
mod in_process_links;
mod native_filename_bytes;
mod output_interrupt_registration;
mod output_path_is_a_directory;
mod quick_exit_mapped_inputs;
mod verbose_open_order_is_stable;
