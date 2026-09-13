//! Environment check. Thin wrapper over `redbg_extern::discover` so that the developer
//! report and the user-facing `redbg doctor` report cannot drift apart.

use anyhow::Result;

pub use redbg_extern::discover::which;

pub fn run() -> Result<()> {
    let statuses = redbg_extern::survey();
    print!("{}", redbg_extern::discover::render(&statuses, true));

    // The toolchain itself is a development concern, so it is reported here and not in the
    // user-facing survey.
    println!("  \x1b[2mtoolchain: {}\x1b[0m", toolchain());
    println!();

    let missing: Vec<&str> = statuses
        .iter()
        .filter(|s| !s.is_available() && s.tool.is_required())
        .map(|s| s.tool.name())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("required tool(s) missing: {}", missing.join(", "))
    }
}

fn toolchain() -> String {
    std::process::Command::new(env!("CARGO"))
        .arg("--version")
        .output()
        .ok()
        .map_or_else(
            || "cargo: unknown".to_string(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
        )
}
