use std::env;
use std::fs;
use std::path::PathBuf;

// Release packaging supplies the native host built for the same target. Plain
// cargo builds (including Unix previews) can still use a sibling executable.
fn main() -> std::io::Result<()> {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=keyfold.ico");
        println!("cargo:rerun-if-changed=keyfold.rc");
        println!("cargo:rerun-if-env-changed=RC");
        embed_resource::compile_for("keyfold.rc", ["keyfold-windows"], embed_resource::NONE)
            .manifest_required()
            .map_err(|err| std::io::Error::other(format!("Embedding Keyfold icon: {err:?}")))?;
    }

    println!("cargo:rerun-if-env-changed=KEYFOLD_BUNDLED_HOST");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap_or_default());
    let dest = out_dir.join("native-host.bin");
    if let Some(host) = env::var_os("KEYFOLD_BUNDLED_HOST") {
        let host = PathBuf::from(host).canonicalize()?;
        println!("cargo:rerun-if-changed={}", host.display());
        if fs::copy(host, dest)? == 0 {
            return Err(std::io::Error::other("Empty Keyfold Native Messaging host"));
        }
    } else {
        fs::write(dest, [])?;
    }

    println!("cargo:rerun-if-env-changed=KEYFOLD_BUNDLED_CLI");
    let cli_dest = out_dir.join("cli.bin");
    if let Some(cli) = env::var_os("KEYFOLD_BUNDLED_CLI") {
        let cli = PathBuf::from(cli).canonicalize()?;
        println!("cargo:rerun-if-changed={}", cli.display());
        if fs::copy(cli, cli_dest)? == 0 {
            return Err(std::io::Error::other("Empty Keyfold CLI (kfold) binary"));
        }
    } else {
        fs::write(cli_dest, [])?;
    }
    Ok(())
}
