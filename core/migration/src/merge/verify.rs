//! Merging non-conflicting existing custom sections into an overwritten Login item.

use std::collections::{BTreeMap, BTreeSet};

use super::model::*;

/// Preserves non-conflicting existing custom fields while keeping section scope (`F206`) and
/// raw-value secret preservation for whitespace-only/whitespace-padded secrets (`F207`).
///
/// Indexes `incoming` per section (storing each normalized section name once rather than
/// cloning it into every field key, `F822`) and indexes section positions for O(log S)
/// section merge (`F831`).
pub(super) fn merge_non_conflicting_existing_sections(
    incoming: &mut Vec<FieldSection>,
    existing: &[FieldSection],
) -> bool {
    #[derive(Default)]
    struct IncomingSectionIndex<'a> {
        named_labels: BTreeSet<(ExtraFieldType, String)>,
        unnamed_vals: BTreeSet<(ExtraFieldType, &'a str, &'a str, &'a str)>,
        all_vals: BTreeSet<(ExtraFieldType, &'a str, &'a str, &'a str)>,
    }

    let mut preserved_otp = false;
    let mut pending_by_section: Vec<(String, Vec<ExtraField>)> = Vec::new();
    {
        let mut incoming_otp_vals: BTreeSet<&str> = BTreeSet::new();
        let mut incoming_has_primary_protected_username = false;
        let mut incoming_by_sec: BTreeMap<String, IncomingSectionIndex<'_>> = BTreeMap::new();
        for sec in incoming.iter() {
            let sec_low = sec.name.trim().to_ascii_lowercase();
            let sec_idx = incoming_by_sec.entry(sec_low).or_default();
            for inc in &sec.fields {
                if inc.id.eq_ignore_ascii_case(crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID) {
                    incoming_has_primary_protected_username = true;
                }
                if inc.field_type == ExtraFieldType::Otp {
                    incoming_otp_vals.insert(inc.value.trim());
                    continue;
                }
                let is_secret = matches!(
                    inc.field_type,
                    ExtraFieldType::Password | ExtraFieldType::Question
                );
                let il = inc.label.trim().to_ascii_lowercase();
                let (v, r, p) = if is_secret {
                    (inc.value.as_str(), "", "")
                } else {
                    (inc.value.trim(), inc.region.trim(), inc.postal.trim())
                };
                if !il.is_empty() {
                    sec_idx.named_labels.insert((inc.field_type, il));
                } else {
                    sec_idx.unnamed_vals.insert((inc.field_type, v, r, p));
                }
                sec_idx.all_vals.insert((inc.field_type, v, r, p));
            }
        }

        for sec in existing {
            let sec_name_low = sec.name.trim().to_ascii_lowercase();
            let sec_idx = incoming_by_sec.get(&sec_name_low);
            let mut extras_for_sec: Vec<ExtraField> = Vec::new();
            for ef in &sec.fields {
                let is_secret =
                    matches!(ef.field_type, ExtraFieldType::Password | ExtraFieldType::Question);
                if is_secret {
                    if ef.value.is_empty() {
                        continue;
                    }
                } else if ef.value.trim().is_empty()
                    && ef.region.trim().is_empty()
                    && ef.postal.trim().is_empty()
                {
                    continue;
                }
                let conflict = if incoming_has_primary_protected_username
                    && ef.id.eq_ignore_ascii_case(crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID)
                {
                    true
                } else if ef.field_type == ExtraFieldType::Otp {
                    incoming_otp_vals.contains(ef.value.trim())
                } else if let Some(idx) = sec_idx {
                    let el = ef.label.trim().to_ascii_lowercase();
                    let (v, r, p) = if is_secret {
                        (ef.value.as_str(), "", "")
                    } else {
                        (ef.value.trim(), ef.region.trim(), ef.postal.trim())
                    };
                    if !el.is_empty() {
                        idx.named_labels.contains(&(ef.field_type, el))
                            || idx.unnamed_vals.contains(&(ef.field_type, v, r, p))
                    } else {
                        idx.all_vals.contains(&(ef.field_type, v, r, p))
                    }
                } else {
                    false
                };
                if !conflict {
                    if ef.field_type == ExtraFieldType::Otp {
                        preserved_otp = true;
                    }
                    extras_for_sec.push(ef.clone());
                }
            }
            if !extras_for_sec.is_empty() {
                pending_by_section.push((sec.name.clone(), extras_for_sec));
            }
        }
    }

    if !pending_by_section.is_empty() {
        let mut section_pos: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, sec) in incoming.iter().enumerate() {
            section_pos
                .entry(sec.name.trim().to_ascii_lowercase())
                .or_insert(idx);
        }
        for (sec_name, fields) in pending_by_section {
            let sec_low = sec_name.trim().to_ascii_lowercase();
            if let Some(&idx) = section_pos.get(&sec_low)
                && let Some(target_sec) = incoming.get_mut(idx)
            {
                target_sec.fields.extend(fields);
            } else {
                let new_idx = incoming.len();
                incoming.push(FieldSection {
                    id: new_id(),
                    name: sec_name,
                    fields,
                });
                section_pos.insert(sec_low, new_idx);
            }
        }
    }
    preserved_otp
}
