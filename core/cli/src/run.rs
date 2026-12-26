//! `kfold run` — secret-less subprocess execution with streaming stdout/stderr redaction.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;

use keyfold_native_host::json::{JsonValue, jstr, obj};
use zeroize::Zeroizing;

use crate::envfile::load_env_file;
use crate::masking::SecretScrubber;
use crate::transport::{CliClient, CliRpcError};
use crate::uri::SecretRef;

#[derive(Clone, Debug)]
pub struct RunOptions {
    pub env_files: Vec<PathBuf>,
    pub items: Vec<String>,
    pub vault: Option<String>,
    pub no_masking: bool,
    pub pass_session: bool,
    pub program: String,
    pub args: Vec<String>,
}

pub fn execute_run(client: &mut CliClient, opts: &RunOptions) -> Result<i32, CliRpcError> {
    let mut env_overrides: BTreeMap<String, String> = BTreeMap::new();
    let mut ref_set: BTreeSet<String> = BTreeSet::new();

    // 1. Scan inherited environment variables for `kfold://` references.
    for (k, v) in env::vars() {
        if SecretRef::is_secret_ref(&v) {
            let parsed = SecretRef::parse(&v).map_err(|e| {
                CliRpcError::simple(
                    "invalid_reference",
                    format!("Environment variable {k} contains invalid reference ({e})"),
                )
            })?;
            ref_set.insert(parsed.raw.clone());
            env_overrides.insert(k, parsed.raw);
        }
    }

    // 2. Load `--env-file` files in order (later files override earlier ones).
    for path in &opts.env_files {
        let entries = load_env_file(path)
            .map_err(|e| CliRpcError::simple("env_file_error", e))?;
        for entry in entries {
            if SecretRef::is_secret_ref(&entry.value) {
                let parsed = SecretRef::parse(&entry.value).map_err(|e| {
                    CliRpcError::simple(
                        "invalid_reference",
                        format!(
                            "Env file {} key {} contains invalid reference ({e})",
                            path.display(),
                            entry.key
                        ),
                    )
                })?;
                ref_set.insert(parsed.raw.clone());
                env_overrides.insert(entry.key, parsed.raw);
            } else {
                env_overrides.insert(entry.key, entry.value);
            }
        }
    }

    // 3. Parse `--item` entries (`Vault/Item` or `Item` with optional `--vault`).
    let mut item_envs: Vec<JsonValue> = Vec::new();
    for raw_item in &opts.items {
        let (v, i) = if let Some((left, right)) = raw_item.split_once('/') {
            (Some(left.trim().to_string()), right.trim().to_string())
        } else {
            (opts.vault.clone(), raw_item.trim().to_string())
        };
        if i.is_empty() {
            return Err(CliRpcError::simple(
                "invalid_request",
                "Empty --item specification.",
            ));
        }
        let mut fields = vec![("item", jstr(i))];
        if let Some(vault_name) = v.filter(|s| !s.is_empty()) {
            fields.push(("vault", jstr(vault_name)));
        }
        item_envs.push(obj(fields));
    }

    let command_summary = build_command_summary(&opts.program, &opts.args);
    let mut resolved_refs: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut resolved_item_envs: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut secret_values: Vec<Zeroizing<String>> = Vec::new();

    // 4. Batch-resolve all references and item env bundles in one host RPC (one approval prompt!).
    if !ref_set.is_empty() || !item_envs.is_empty() {
        let refs_json: Vec<JsonValue> = ref_set.iter().map(|r| jstr(r.as_str())).collect();
        let data = client.call(
            "resolve_refs",
            vec![
                ("purpose", jstr("run")),
                ("refs", JsonValue::Array(refs_json)),
                ("itemEnvs", JsonValue::Array(item_envs)),
                ("command", jstr(command_summary.as_str())),
            ],
            Some(&command_summary),
        )?;

        if let Some(values_obj) = data.get("values").and_then(JsonValue::as_object) {
            for (ref_key, val) in values_obj {
                if let Some(s) = val.as_str() {
                    let z = Zeroizing::new(s.to_string());
                    secret_values.push(z.clone());
                    resolved_refs.insert(ref_key.clone(), z);
                }
            }
        }
        if let Some(env_obj) = data.get("env").and_then(JsonValue::as_object) {
            for (env_key, val) in env_obj {
                if let Some(s) = val.as_str() {
                    let z = Zeroizing::new(s.to_string());
                    secret_values.push(z.clone());
                    resolved_item_envs.insert(env_key.clone(), z);
                }
            }
        }
    }

    // 5. Build child process command with injected env and stripped `KEYFOLD_SESSION`.
    let mut cmd = Command::new(&opts.program);
    cmd.args(&opts.args);
    if !opts.pass_session {
        cmd.env_remove("KEYFOLD_SESSION");
    }

    for (k, v) in &resolved_item_envs {
        cmd.env(k, v.as_str());
    }
    for (k, v) in &env_overrides {
        if let Some(resolved) = resolved_refs.get(v) {
            cmd.env(k, resolved.as_str());
        } else {
            cmd.env(k, v);
        }
    }

    if opts.no_masking || secret_values.is_empty() {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = cmd.status().map_err(|e| {
            CliRpcError::simple(
                "exec_failed",
                format!("Failed to execute '{}': {e}", opts.program),
            )
        })?;
        return Ok(exit_code_from_status(status));
    }

    // 6. Masked execution: intercept child stdout/stderr through streaming SecretScrubber.
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        CliRpcError::simple(
            "exec_failed",
            format!("Failed to execute '{}': {e}", opts.program),
        )
    })?;

    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let secrets_out: Vec<Zeroizing<String>> = secret_values.clone();
    let secrets_err: Vec<Zeroizing<String>> = secret_values;

    let out_handle = thread::spawn(move || {
        if let Some(mut reader) = child_stdout {
            let mut scrubber = SecretScrubber::from_secrets(&secrets_out);
            let mut stdout = io::stdout().lock();
            pump_scrubbed(&mut reader, &mut scrubber, &mut stdout);
        }
    });

    let err_handle = thread::spawn(move || {
        if let Some(mut reader) = child_stderr {
            let mut scrubber = SecretScrubber::from_secrets(&secrets_err);
            let mut stderr = io::stderr().lock();
            pump_scrubbed(&mut reader, &mut scrubber, &mut stderr);
        }
    });

    let status = child.wait().map_err(|e| {
        CliRpcError::simple(
            "exec_failed",
            format!("Failed waiting for '{}': {e}", opts.program),
        )
    })?;

    let _ = out_handle.join();
    let _ = err_handle.join();

    Ok(exit_code_from_status(status))
}

fn pump_scrubbed<R: Read, W: io::Write>(
    reader: &mut R,
    scrubber: &mut SecretScrubber,
    writer: &mut W,
) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = buf.get(..n)
                    && scrubber.write_chunk(slice, writer).is_err()
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = scrubber.finish(writer);
}

fn build_command_summary(program: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(program.to_string());
    for arg in args.iter().take(12) {
        parts.push(arg.clone());
    }
    if args.len() > 12 {
        parts.push("...".to_string());
    }
    parts.join(" ")
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}
