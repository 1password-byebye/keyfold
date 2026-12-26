//! `kfold inject` — resolves `{{ kfold://Vault/Item/Field }}` templates with 0600 file safety.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::PathBuf;

use keyfold_native_host::json::{JsonValue, jstr};
use zeroize::Zeroizing;

use crate::transport::{CliClient, CliRpcError};
use crate::uri::find_template_refs;

#[derive(Clone, Debug, Default)]
pub struct InjectOptions {
    pub input_file: Option<PathBuf>,
    pub output_file: Option<PathBuf>,
    pub force: bool,
}

pub fn execute_inject(client: &mut CliClient, opts: &InjectOptions) -> Result<(), CliRpcError> {
    let template = match &opts.input_file {
        Some(path) => fs::read_to_string(path).map_err(|e| {
            CliRpcError::simple(
                "io_error",
                format!("Failed to read template {}: {e}", path.display()),
            )
        })?,
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| CliRpcError::simple("io_error", format!("Failed reading stdin: {e}")))?;
            buf
        }
    };

    let spans = find_template_refs(&template)
        .map_err(|e| CliRpcError::simple("invalid_reference", e))?;

    let mut unique_refs: BTreeSet<String> = BTreeSet::new();
    for (_, _, parsed) in &spans {
        unique_refs.insert(parsed.raw.clone());
    }

    let mut resolved: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    if !unique_refs.is_empty() {
        let refs_json: Vec<JsonValue> = unique_refs.iter().map(|r| jstr(r.as_str())).collect();
        let data = client.call(
            "resolve_refs",
            vec![
                ("purpose", jstr("inject")),
                ("refs", JsonValue::Array(refs_json)),
            ],
            None,
        )?;
        if let Some(values_obj) = data.get("values").and_then(JsonValue::as_object) {
            for (k, v) in values_obj {
                if let Some(s) = v.as_str() {
                    resolved.insert(k.clone(), Zeroizing::new(s.to_string()));
                }
            }
        }
    }

    let mut rendered = Zeroizing::new(String::with_capacity(template.len()));
    let mut cursor = 0usize;
    for (start, end, parsed) in &spans {
        if let Some(prefix) = template.get(cursor..*start) {
            rendered.push_str(prefix);
        }
        let val = resolved.get(&parsed.raw).ok_or_else(|| {
            CliRpcError::simple(
                "field_not_found",
                format!("Host did not return value for {}", parsed.raw),
            )
        })?;
        rendered.push_str(val.as_str());
        cursor = *end;
    }
    if let Some(tail) = template.get(cursor..) {
        rendered.push_str(tail);
    }

    match &opts.output_file {
        Some(out_path) => {
            if out_path.exists() && !opts.force {
                return Err(CliRpcError::simple(
                    "file_exists",
                    format!(
                        "Refusing to overwrite existing file {} (pass --force to overwrite).",
                        out_path.display()
                    ),
                ));
            }
            write_secret_file(out_path, rendered.as_bytes())?;
        }
        None => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(rendered.as_bytes())
                .map_err(|e| CliRpcError::simple("io_error", format!("stdout write failed: {e}")))?;
            let _ = stdout.flush();
        }
    }
    Ok(())
}

fn write_secret_file(path: &PathBuf, bytes: &[u8]) -> Result<(), CliRpcError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| {
        CliRpcError::simple(
            "io_error",
            format!("Failed to create output file {}: {e}", path.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    file.write_all(bytes).map_err(|e| {
        CliRpcError::simple(
            "io_error",
            format!("Failed to write output file {}: {e}", path.display()),
        )
    })?;
    let _ = file.flush();
    Ok(())
}
