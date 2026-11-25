//! The native LTO runtime: the worker, the libLTO C API, bundles, setup, caches, MSYS2 and builds without LTO.
//!
//! Each module holds the regression tests for one subject.

mod coff_comdats;
mod liblto_c_api;
mod msys2_sdk;
mod offline_bundle;
mod optimization_and_retention;
mod runtime_cache_environment;
mod runtime_setup;
mod source_install_without_lto;
mod thinlto_cache_placement;
mod worker_adapter;
