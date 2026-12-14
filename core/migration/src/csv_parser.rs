//! RFC 4180 compliant, zero-unsafe, panic-free CSV parser supporting UTF-8 BOM,
//! CRLF/LF newlines, quoted multiline fields, and escaped double quotes (`""`).

/// Parses a UTF-8 CSV document into rows of cell strings.
pub fn parse_csv(input: &str) -> Vec<Vec<String>> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut chars = clean.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cell.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(ch);
            }
        } else {
            match ch {
                '"' if cell.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut cell));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    row.push(std::mem::take(&mut cell));
                    if !row.iter().all(|c| c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut cell));
                    if !row.iter().all(|c| c.is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => cell.push(other),
            }
        }
    }

    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        if !row.iter().all(|c| c.is_empty()) {
            rows.push(row);
        }
    }

    rows
}
