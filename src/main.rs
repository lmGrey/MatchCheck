#![windows_subsystem = "windows"]

#[cfg(windows)]
mod ui;

#[cfg(windows)]
fn main() {
    if !matchcheck::platform::secure_startup() {
        std::process::exit(1);
    }
    if let Some(code) = matchcheck::isolate::worker_entry(matchcheck::run::evaluate) {
        std::process::exit(code);
    }
    std::process::exit(ui::open());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The MatchCheck desktop client requires Windows 11 x64.");
}
