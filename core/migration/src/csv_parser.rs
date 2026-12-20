//! RFC 4180 compliant, zero-unsafe, panic-free CSV parser supporting UTF-8 BOM,
//! CRLF/LF newlines, quoted multiline fields, and escaped double quotes (`""`).

use crate::providers::InputIssue;

/// Parses a UTF-8 CSV document into rows of cell strings.
pub fn parse_csv(input: &str) -> Vec<Vec<String>> {
    read_rows(input).into_iter().map(|row| row.cells).collect()
}

struct CsvRow {
    cells: Vec<String>,
    quote_issue: Option<InputIssue>,
}

/// OTP columns have the same sensitivity regardless of which CSV provider is selected.
pub(crate) const OTP_HEADERS: &[&str] = &[
    "otpauth", "otp", "totp", "one-time password", "one time password",
    "otp secret", "totp secret", "2fa",
];

pub(crate) struct ImportCsv {
    pub(crate) header: Vec<String>,
    pub(crate) names: Vec<String>,
    rows: Vec<CsvRow>,
    declared_width: usize,
    header_issue: Option<InputIssue>,
    has_password_column: bool,
}

impl ImportCsv {
    pub(crate) fn read(input: &str) -> Option<Self> {
        let mut rows = read_rows(input).into_iter();
        let CsvRow { cells: header, quote_issue: header_issue } = rows.next()?;
        let names: Vec<_> = header.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
        // A short row may end partway through the preceding value, even if
        // the missing column is a note, a provider alias or a custom field.
        // Ignore unnamed padding and count an explicit empty cell as present.
        let declared_width = names.iter().rposition(|name| !name.is_empty()).map_or(0, |i| i + 1);
        let has_password_column = names.iter().any(|name| name == "password");
        Some(Self { header, names, rows: rows.collect(), declared_width, header_issue, has_password_column })
    }

    /// A missing delimiter can truncate a value and an unquoted delimiter can split it.
    /// Padding may be empty, but a value without a column name cannot be assigned safely.
    /// Omitting the `password` column entirely differs from an explicit empty cell in a
    /// declared `password` column. Only the former needs a warning.
    pub(crate) fn rows(&self) -> impl Iterator<Item = (&[String], Option<InputIssue>)> {
        self.rows.iter().map(|CsvRow { cells: row, quote_issue }| {
            // A bad header affects every column mapping.
            let issue = if let Some(reason) = self.header_issue.or(*quote_issue) {
                Some(reason)
            } else if row.len() < self.declared_width {
                Some(InputIssue::TruncatedCsvRow)
            } else if row.iter().enumerate().any(|(col, value)| {
                self.names.get(col).is_none_or(String::is_empty) && !value.trim().is_empty()
            }) {
                Some(InputIssue::UnexpectedCsvData)
            } else if !self.has_password_column {
                Some(InputIssue::MissingPasswordColumn)
            } else {
                None
            };
            (row.as_slice(), issue)
        })
    }
}

fn read_rows(input: &str) -> Vec<CsvRow> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut after_quote = false;
    let mut bad_quote = false;
    let mut chars = clean.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch != '"' {
                cell.push(ch);
            } else if chars.peek() == Some(&'"') {
                let _ = chars.next();
                cell.push('"');
            } else {
                in_quotes = false;
                after_quote = true;
            }
            continue;
        }
        match ch {
            '"' if cell.is_empty() && !after_quote => in_quotes = true,
            ',' | '\r' | '\n' => {
                after_quote = false;
                row.push(std::mem::take(&mut cell));
                if ch == ',' {
                    continue;
                }
                if ch == '\r' && chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                if row.iter().all(String::is_empty) {
                    row.clear();
                } else {
                    rows.push(CsvRow {
                        cells: std::mem::take(&mut row),
                        quote_issue: bad_quote.then_some(InputIssue::InvalidCsvQuote),
                    });
                }
                bad_quote = false;
            }
            _ => {
                // Keep the original permissive preview, but after a closing
                // quote only a delimiter or end of record is unambiguous.
                bad_quote |= after_quote || ch == '"';
                cell.push(ch);
            }
        }
    }

    row.push(cell);
    if !row.iter().all(String::is_empty) {
        rows.push(CsvRow {
            cells: row,
            quote_issue: if in_quotes { Some(InputIssue::TruncatedCsvRow) } else { bad_quote.then_some(InputIssue::InvalidCsvQuote) },
        });
    }
    rows
}
