//! Release versions: `MAJOR.MINOR.PATCH`, optionally followed by `-alpha.N`, `-beta.N` or `-rc.N`.

/// Declared in release order, so the derived ordering puts a stable build after its previews.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Alpha(u32),
    Beta(u32),
    Rc(u32),
    Stable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub stage: Stage,
}

impl Version {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (numbers, stage) = match text.split_once('-') {
            None => (text, Stage::Stable),
            Some((numbers, stage)) => {
                let (name, n) = stage.split_once('.')?;
                let n = number(n)?;
                let stage = match name {
                    "alpha" => Stage::Alpha(n),
                    "beta" => Stage::Beta(n),
                    "rc" => Stage::Rc(n),
                    _ => return None,
                };
                (numbers, stage)
            }
        };
        let mut parts = numbers.split('.').map(number);
        let version = Self {
            major: parts.next()??,
            minor: parts.next()??,
            patch: parts.next()??,
            stage,
        };
        parts.next().is_none().then_some(version)
    }

    #[must_use]
    pub fn is_preview(&self) -> bool {
        self.stage != Stage::Stable
    }

    /// Four numbers in release order, for browser extensions, which allow nothing else. The last
    /// one is the stage from `scripts/release.mjs`.
    #[must_use]
    pub fn four_numbers(&self) -> String {
        let stage = match self.stage {
            Stage::Alpha(n) => n,
            Stage::Beta(n) => 200 + n,
            Stage::Rc(n) => 400 + n,
            Stage::Stable => 999,
        };
        format!("{}.{}.{}.{stage}", self.major, self.minor, self.patch)
    }

    /// Stable builds never move to a preview. A preview moves to whatever is newer.
    #[must_use]
    pub fn accepts(&self, candidate: &Self) -> bool {
        candidate > self && (self.is_preview() || !candidate.is_preview())
    }
}

/// Plain decimal digits. `parse::<u32>` alone would also take `+1` and `01`.
fn number(text: &str) -> Option<u32> {
    let plain = text.bytes().all(|b| b.is_ascii_digit()) && (text.len() == 1 || !text.starts_with('0'));
    if plain { text.parse().ok() } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_sort_in_release_order() {
        let ordered = [
            "0.1.0-alpha.1", "0.1.0-alpha.2", "0.1.0-beta.1", "0.1.0-beta.2", "0.1.0-beta.10",
            "0.1.0-rc.1", "0.1.0", "0.1.1-beta.1", "0.1.1", "0.2.0-alpha.1", "0.2.0", "0.10.0", "1.0.0",
        ];
        let parsed: Vec<Version> = ordered.iter().filter_map(|v| Version::parse(v)).collect();
        assert_eq!(parsed.len(), ordered.len());
        assert!(parsed.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn only_released_forms_parse() {
        for bad in [
            "", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.3-", "1.2.3-beta", "1.2.3-beta.", "1.2.3-beta.1.2",
            "1.2.3-dev.1", "1.2.3-Beta.1", "01.2.3", "1.2.3-beta.01", "+1.2.3", "1.2.3-beta.+1", " 1.2.3",
            "1.2.3 ", "1.2.-3", "1.2.3+build", "99999999999.0.0",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn four_numbers_keep_the_stage() {
        for (version, numbers) in [
            ("0.1.0-alpha.7", "0.1.0.7"), ("0.1.0-beta.3", "0.1.0.203"), ("1.2.3-rc.1", "1.2.3.401"), ("1.2.3", "1.2.3.999"),
        ] {
            assert_eq!(Version::parse(version).map(|v| v.four_numbers()).as_deref(), Some(numbers));
        }
    }

    #[test]
    fn stable_builds_ignore_previews() {
        let accepts = |current: &str, candidate: &str| {
            Version::parse(current).zip(Version::parse(candidate)).is_some_and(|(a, b)| a.accepts(&b))
        };
        assert!(accepts("0.1.0", "0.1.1"));
        assert!(!accepts("0.1.0", "0.2.0-beta.1"));
        assert!(!accepts("0.1.0", "0.1.0"));
        assert!(!accepts("0.1.1", "0.1.0"));
        assert!(accepts("0.1.0-beta.2", "0.1.0-beta.3"));
        assert!(accepts("0.1.0-beta.2", "0.1.0"));
        assert!(!accepts("0.1.0-beta.3", "0.1.0-beta.2"));
    }
}
