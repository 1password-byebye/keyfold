//! Rules for choosing a new master password. Unlocking and restoring never apply them,
//! so a password chosen before these rules existed keeps working.
//!
//! The estimate is a floor against obvious choices, not proof of strength: it knows
//! common passwords, sequences, keyboard rows, repeats, years and the identity name,
//! but it cannot recognise a birthday, a pet or a quotation.

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::password_gen::generate_passphrase;

/// Also written out in `masterPassword.hint` and `masterPassword.tooShort` in `locales/*.json`.
pub const MIN_CHARS: usize = 12;
/// 5 of 128 words, 4 digits and a symbol: about 51 bits even if the format is known.
const SUGGESTED_WORDS: usize = 5;
/// Bounds the work per keystroke. More characters can only add strength.
const SCAN_CHARS: usize = 64;

const FAIR_BITS: u32 = 40;
const GOOD_BITS: u32 = 56;
const STRONG_BITS: u32 = 72;

const NAME_BITS: u32 = 3;
const REPEAT_BITS: u32 = 2;
const RUN_BITS: u32 = 5;
const WORD_BITS: u32 = 6;

/// Fragments that lead guessing lists. Compared without case and with `@`→a, `0`→o and so on.
const COMMON: &[&str] = &[
    "password", "passwort", "passw", "passcode", "passphrase", "secret", "login", "admin", "administrator",
    "root", "user", "guest", "test", "demo", "sample", "example", "default", "changeme", "letmein", "welcome",
    "hello", "master", "keyfold", "kfold", "manager", "access", "private", "security", "unlock", "vault",
    "iloveyou", "loveyou", "love", "baby", "angel", "princess", "sunshine", "shadow", "dragon", "monkey",
    "tiger", "football", "baseball", "basketball", "soccer", "hockey", "superman", "batman", "pokemon",
    "starwars", "trustno", "whatever", "freedom", "flower", "cookie", "summer", "winter", "spring", "autumn",
    "monday", "friday", "january", "december", "michael", "jordan", "jessica", "daniel", "ashley", "charlie",
    "google", "facebook", "apple", "iphone", "android", "windows", "microsoft", "samsung", "wechat", "alipay",
    "taobao", "github", "internet", "computer", "server", "database", "abc", "asd", "qwe", "zxc", "qaz", "wsx",
    "woaini", "aini", "mima", "wode", "nihao", "zhongguo", "beijing", "shanghai", "5201314", "1314520", "520",
    "1314", "147258369", "147258", "159357", "159753", "112233", "445566", "778899", "121212", "123123",
    "пароль", "привет", "любовь", "sakura", "nihon", "parol", "密码", "我爱你", "パスワード",
];

/// Runs of four or more neighbouring keys, in either direction, count as one choice.
const KEYBOARD: &[&str] = &[
    "1234567890", "!@#$%^&*()", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qwertzuiop",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "qazwsxedcrfvtgbyhnujmikolp", "1q2w3e4r5t6y7u8i9o0p",
    "йцукенгшщзхъ", "фывапролджэ", "ячсмитьбю",
];

/// What a platform shows for a password being typed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assessment {
    /// Filled bars: 0 empty, 1 not allowed, 2 fair, 3 good, 4 strong.
    pub level: u8,
    /// Characters still needed. Level 1 with nothing missing means easy to guess.
    pub missing: u32,
}

impl Assessment {
    #[must_use]
    pub fn accepted(self) -> bool {
        self.level >= 2
    }
}

/// Every path that sets a new master password calls this before deriving a key.
/// The error is a `locales/*.json` key.
pub fn check(password: &str, identity_name: &str) -> Result<(), &'static str> {
    match assess(password, identity_name) {
        a if a.accepted() => Ok(()),
        Assessment { missing: 1.., .. } => Err("masterPassword.tooShort"),
        _ => Err("masterPassword.guessable"),
    }
}

#[must_use]
pub fn assess(password: &str, identity_name: &str) -> Assessment {
    // Count what the key derivation sees, so an accent typed two ways is one character.
    let count = password.nfc().count();
    let missing = u32::try_from(MIN_CHARS.saturating_sub(count)).unwrap_or(0);
    if missing > 0 {
        return Assessment { level: u8::from(count > 0), missing };
    }
    let level = match guess_bits(&folded(password), &folded(identity_name.trim())) {
        STRONG_BITS.. => 4,
        GOOD_BITS.. => 3,
        FAIR_BITS.. => 2,
        _ => 1,
    };
    Assessment { level, missing: 0 }
}

/// A random passphrase that is easier to write down and remember than random characters.
pub fn suggest() -> Result<Zeroizing<String>, CryptoError> {
    generate_passphrase(SUGGESTED_WORDS)
}

fn folded(text: &str) -> Zeroizing<Vec<char>> {
    // Reserved up front: growing would leave unwiped copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(SCAN_CHARS));
    out.extend(text.nfc().flat_map(char::to_lowercase).take(SCAN_CHARS));
    out
}

/// Cheapest way to build the password from known fragments and single characters.
fn guess_bits(chars: &[char], name: &[char]) -> u32 {
    let mut best: Zeroizing<Vec<u32>> = Zeroizing::new(Vec::with_capacity(chars.len() + 1));
    best.push(0);
    for (last, c) in chars.iter().enumerate() {
        let mut bits = best.last().copied().unwrap_or(0) + char_bits(*c);
        for (start, before) in best.iter().enumerate().take(last) {
            let (Some(head), Some(token)) = (chars.get(..start), chars.get(start..=last)) else { continue };
            if let Some(cost) = fragment_bits(token, head, name) {
                bits = bits.min(before + cost);
            }
        }
        best.push(bits);
    }
    best.last().copied().unwrap_or(0)
}

fn char_bits(c: char) -> u32 {
    match c {
        '0'..='9' => 3,
        // One ideograph or Hangul syllable is a choice among thousands.
        '\u{3400}'..='\u{9fff}' | '\u{ac00}'..='\u{d7a3}' => 8,
        _ => 4,
    }
}

/// `token` has at least two characters.
fn fragment_bits(token: &[char], before: &[char], name: &[char]) -> Option<u32> {
    let long = token.len() >= 3;
    if long && before.windows(token.len()).any(|w| w == token) {
        Some(REPEAT_BITS)
    } else if token == name {
        Some(NAME_BITS)
    } else if (long && is_run(token)) || is_year(token) || is_keyboard_run(token) {
        Some(RUN_BITS)
    } else if COMMON.iter().any(|w| is_word(token, w)) {
        Some(WORD_BITS)
    } else {
        None
    }
}

/// `aaaa`, `1234`, `dcba`.
fn is_run(token: &[char]) -> bool {
    let step = |w: &[char]| match w {
        [a, b] => i64::from(u32::from(*b)) - i64::from(u32::from(*a)),
        _ => i64::MAX,
    };
    let mut steps = token.windows(2).map(step);
    let Some(first) = steps.next() else { return false };
    let ordered = first == 0 || (first.abs() == 1 && token.iter().all(|c| c.is_alphanumeric()));
    ordered && steps.all(|s| s == first)
}

fn is_year(token: &[char]) -> bool {
    matches!(token, ['1', '9', a, b] | ['2', '0', a, b] if a.is_ascii_digit() && b.is_ascii_digit())
}

fn is_keyboard_run(token: &[char]) -> bool {
    token.len() >= 4 && KEYBOARD.iter().any(|row| {
        let hit = |row: Vec<char>| row.windows(token.len()).any(|w| w == token);
        hit(row.chars().collect()) || hit(row.chars().rev().collect())
    })
}

fn is_word(token: &[char], word: &str) -> bool {
    let mut letters = word.chars();
    token.iter().all(|c| letters.next().is_some_and(|w| *c == w || looks_like(*c, w)))
        && letters.next().is_none()
}

fn looks_like(typed: char, letter: char) -> bool {
    matches!((typed, letter),
        ('@' | '4', 'a') | ('0', 'o') | ('1' | '!', 'i' | 'l') | ('3', 'e') | ('$' | '5', 's') | ('7', 't'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(password: &str) -> u8 {
        assess(password, "Personal").level
    }

    #[test]
    fn length_is_counted_in_characters_after_normalization() {
        assert_eq!(assess("", ""), Assessment { level: 0, missing: 12 });
        assert_eq!(assess("vT9#kq", ""), Assessment { level: 1, missing: 6 });
        assert_eq!(assess("vT9#kqLw2!x", ""), Assessment { level: 1, missing: 1 });
        assert!(assess("vT9#kqLw2!xR", "").accepted());
        // Eleven characters, typed as twelve code points.
        assert_eq!(assess("vT9#kqLw2!e\u{301}", "").missing, 1);
        assert!(assess("窗外的雨下了整夜还没有停", "").accepted());
    }

    #[test]
    fn easy_guesses_are_refused_however_long_they_are() {
        for password in [
            "123456789012", "aaaaaaaaaaaaaaaaaaaaaaaa", "abcdefghijklmnop", "abcabcabcabcabc", "1111222233334444",
            "password1234", "Password2024!", "P@ssw0rd2024!!", "p@$$w0rd-1234", "passwordpassword", "MasterPassword1",
            "qwertyuiop12", "poiuytrewq98", "1qaz2wsx3edc", "qazwsxedcrfv", "1q2w3e4r5t6y", "!@#$%^&*()12",
            "iloveyou1234", "adminadmin12", "welcome12345", "Keyfold12345", "Summer2024!!", "changeme2026",
            "woaini1314520", "5201314520520", "198812251225", "147258369147", "йцукенгшщзхъ", "пароль123456",
        ] {
            assert_eq!(assess(password, "Personal"), Assessment { level: 1, missing: 0 }, "{password}");
        }
    }

    #[test]
    fn the_identity_name_adds_almost_nothing() {
        assert!(assess("zhangwei-8264", "").accepted());
        assert!(!assess("ZhangWei-8264", " zhangwei ").accepted());
        assert!(!assess("张伟张伟张伟19901212", "张伟").accepted());
        // A one-letter name must not make that letter free.
        assert_eq!(assess("vT9#kqLw2!xR", "v"), assess("vT9#kqLw2!xR", ""));
    }

    #[test]
    fn unrelated_words_and_random_characters_are_accepted() {
        assert_eq!(level("kiwi-tractor"), 2);
        assert_eq!(level("kiwi tractor fog"), 3);
        assert_eq!(level("kiwi tractor foggy lamp"), 4);
        assert_eq!(level("vT9#kqLw2!xR"), 2);
        // A common word is fine as one part of a longer phrase.
        assert!(assess("summer kiwi tractor", "").accepted());
        assert!(assess(&"kiwi tractor foggy lamp ".repeat(200), "").accepted());
    }

    #[test]
    fn suggestions_pass_the_rule_and_differ() {
        let first = suggest().unwrap();
        assert_eq!(level(&first), 4);
        assert_ne!(*first, *suggest().unwrap());
    }

    #[test]
    fn check_names_the_reason() {
        assert_eq!(check("short", ""), Err("masterPassword.tooShort"));
        assert_eq!(check("password1234", ""), Err("masterPassword.guessable"));
        assert_eq!(check("kiwi-tractor", ""), Ok(()));
    }
}
