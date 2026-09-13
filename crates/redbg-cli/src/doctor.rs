//! `redbg doctor` — the user-facing environment report.

use anyhow::Result;

pub(crate) fn run(json: bool) -> Result<()> {
    let statuses = redbg_extern::survey();
    if json {
        let tools: Vec<_> = statuses
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.tool.name(),
                    "available": s.is_available(),
                    "path": s.path,
                    "version": s.version,
                    "degrades": s.tool.degrades(),
                    "install": s.tool.install_hint(),
                })
            })
            .collect();
        let body = serde_json::json!({"schema": "redbg.v1", "tools": tools});
        println!("{}", serde_json::to_string(&body)?);
    } else {
        let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
        print!("{}", redbg_extern::discover::render(&statuses, color));
        println!();
    }
    Ok(())
}
