//! Bounded warnings and the expansion budget that cap memory amplification on hostile input.

use crate::MigrationError;

pub(super) const MAX_CXF_WARNINGS: usize = 2048;
const TRUNCATED: &str = "warnings_truncated:additional_migration_warnings_omitted";

pub(super) const MAX_CXF_WARNING_CHARS: usize = 384;

pub(super) const MAX_CXF_EXPANDED_METADATA_BYTES: usize = 32 * 1024 * 1024;

pub(super) fn charge_cxf_metadata_budget(bytes: usize, used: &mut usize) -> Result<(), MigrationError> {
    *used = used.saturating_add(bytes);
    if *used > MAX_CXF_EXPANDED_METADATA_BYTES {
        return Err(MigrationError::InputTooLarge);
    }
    Ok(())
}

/// Longest parent path a derived field label carries forward.
pub(super) const MAX_DERIVED_LABEL_PREFIX_BYTES: usize = 256;

/// Label of a member nested under `parent`: `parent` followed by `suffix` (`.name` or `[3]`).
///
/// The parent part is cut to a fixed length first. Without that, one very long member name
/// would be copied into the label of every descendant, and a small file could expand into
/// gigabytes of labels. Every caller has already reported the member as unrecognized, so a
/// shortened path never hides anything from the shred gate.
pub(super) fn derived_label(parent: &str, suffix: core::fmt::Arguments<'_>) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    if parent.len() <= MAX_DERIVED_LABEL_PREFIX_BYTES {
        out.push_str(parent);
    } else {
        let mut cut = MAX_DERIVED_LABEL_PREFIX_BYTES;
        while !parent.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push_str(parent.get(..cut).unwrap_or(""));
        out.push('\u{2026}');
    }
    let _ = out.write_fmt(suffix);
    out
}

pub(crate) fn truncate_warn_label(raw: &str) -> String {
    raw.chars().take(128).collect()
}

pub(crate) fn push_bounded_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_CXF_WARNINGS {
        let bounded = if msg.chars().count() > MAX_CXF_WARNING_CHARS {
            msg.chars().take(MAX_CXF_WARNING_CHARS).collect()
        } else {
            msg
        };
        warnings.push(bounded);
    } else if warnings.len() == MAX_CXF_WARNINGS {
        warnings.push(TRUNCATED.into());
    }
}

/// One example of each confirmed omission takes precedence over
/// ordinary validation messages, even if the warning budget is full.
pub(crate) fn prioritize_warning(warnings: &mut Vec<String>, message: String) {
    let after_notice = usize::from(warnings.first().is_some_and(|w| w == NOTICE));
    warnings.insert(after_notice, message);
    if warnings.len() > MAX_CXF_WARNINGS {
        warnings.truncate(MAX_CXF_WARNINGS);
        warnings.push(TRUNCATED.into());
    }
}

const NOTICE: &str = "credential_not_imported";

/// A refusal carries its own cause, independent of the order of audit diagnostics.
pub(super) fn note_rejected_credential(warnings: &mut Vec<String>, issue: crate::providers::InputIssue, title: &str) {
    if !warnings.first().is_some_and(|w| w == NOTICE) {
        prioritize_warning(warnings, NOTICE.into());
    }
    issue.warn(title, warnings);
}

#[cfg(test)]
mod tests {
    use super::{MAX_DERIVED_LABEL_PREFIX_BYTES, derived_label};

    #[test]
    fn a_derived_label_does_not_carry_a_long_parent_forward() {
        assert_eq!(derived_label("card", format_args!(".{}", "pin")), "card.pin");
        assert_eq!(derived_label("list", format_args!("[{}]", 3)), "list[3]");
        // Four levels below a 1 MiB member name the label is still a few hundred bytes.
        let mut label = "é".repeat(512 * 1024);
        for level in 0..4 {
            label = derived_label(&label, format_args!(".child{level}"));
        }
        assert!(label.len() < MAX_DERIVED_LABEL_PREFIX_BYTES + 64, "{}", label.len());
        assert!(label.ends_with(".child3"));
    }
}
