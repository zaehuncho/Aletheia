// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--static-worker")) {
        std::process::exit(aletheia_app_lib::run_static_worker());
    }
    aletheia_app_lib::run();
}
