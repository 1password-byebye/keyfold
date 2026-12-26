//! Minimal `.env` / `.env.kfold` parser for `kfold run --env-file`.

use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
}

pub fn load_env_file(path: &Path) -> Result<Vec<EnvEntry>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read env file {}: {e}", path.display()))?;
    parse_env_str(&raw)
}

pub fn parse_env_str(content: &str) -> Result<Vec<EnvEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((k, v_raw)) = body.split_once('=') else {
            return Err(format!("invalid env syntax at line {}", idx + 1));
        };
        let key = k.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!("invalid env key at line {}", idx + 1));
        }
        let value = unquote_env_value(v_raw.trim());
        entries.push(EnvEntry {
            key: key.to_string(),
            value,
        });
    }
    Ok(entries)
}

fn unquote_env_value(v: &str) -> String {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = v.get(1..v.len() - 1).unwrap_or("");
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        return v.get(1..v.len() - 1).unwrap_or("").to_string();
    }
    // Strip trailing inline comment preceded by whitespace for unquoted values.
    if let Some(pos) = v.find(" #") {
        return v.get(..pos).unwrap_or(v).trim_end().to_string();
    }
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotenv_lines_and_quotes() {
        let content = r#"
# comment
export STRIPE_KEY="kfold://Agent-Dev/Stripe/secret_key"
DB_DSN='kfold://Agent-Dev/Prod DB/dsn'
PLAIN=hello # inline note
"#;
        let parsed = parse_env_str(content);
        assert_eq!(
            parsed,
            Ok(vec![
                EnvEntry {
                    key: "STRIPE_KEY".to_string(),
                    value: "kfold://Agent-Dev/Stripe/secret_key".to_string(),
                },
                EnvEntry {
                    key: "DB_DSN".to_string(),
                    value: "kfold://Agent-Dev/Prod DB/dsn".to_string(),
                },
                EnvEntry {
                    key: "PLAIN".to_string(),
                    value: "hello".to_string(),
                },
            ])
        );
    }
}
