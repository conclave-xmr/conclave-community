#[path = "../src/cases.rs"]
mod cases;
fn main() -> std::io::Result<()> {
    for (target, name, bytes, _) in cases::inputs() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("corpus")
            .join(target);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}
