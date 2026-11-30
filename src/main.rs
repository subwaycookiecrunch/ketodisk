#[cfg(target_os = "macos")]
mod cli;

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    match cli::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ketodisk: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("ketodisk requires macOS and an APFS volume.");
    std::process::ExitCode::FAILURE
}
