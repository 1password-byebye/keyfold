//! Unbiased CSPRNG password and memorable passphrase generator.
//!
//! Uses rejection sampling over OS CSPRNG output (`getrandom`) so every
//! character/word is drawn uniformly with zero modulo bias.

use zeroize::Zeroizing;

use crate::error::CryptoError;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz"; // omits ambiguous 'l'
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // omits ambiguous 'I', 'O'
const DIGITS: &[u8] = b"23456789"; // omits ambiguous '0', '1'
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";
const PASSPHRASE_SYMBOLS: &[u8] = b"!@#$%^&*+=?";

/// 128 unambiguous, high-clarity words (7 bits of entropy per word).
const WORDLIST: &[&str; 128] = &[
    "acorn", "agate", "alder", "amber", "anchor", "apricot", "arch", "aspen",
    "atlas", "aurora", "badge", "basalt", "beacon", "birch", "bison", "bloom",
    "breeze", "bridge", "brook", "cairn", "canyon", "cedar", "chalk", "cinder",
    "citrus", "cliff", "clover", "cobalt", "comet", "compass", "copper", "coral",
    "crane", "crest", "cypress", "delta", "drift", "dune", "echo", "elm",
    "ember", "falcon", "fern", "fjord", "flint", "fold", "forest", "forge",
    "fossil", "frost", "garden", "garnet", "glacier", "glade", "granite", "grove",
    "harbor", "hazel", "hearth", "heron", "horizon", "indigo", "iris", "island",
    "ivory", "jasper", "juniper", "kayak", "kelp", "kestrel", "lantern", "larch",
    "laurel", "ledger", "lichen", "linen", "lotus", "lunar", "maple", "marble",
    "meadow", "mesa", "mineral", "mint", "mirror", "mist", "moss", "nebula",
    "nectar", "oak", "obsidian", "ochre", "olive", "onyx", "opal", "orbit",
    "orchard", "origami", "osprey", "otter", "pebble", "pelican", "petal", "pine",
    "plume", "poplar", "prism", "quartz", "quill", "raven", "reef", "ridge",
    "river", "robin", "saffron", "sage", "sequoia", "shadow", "shell", "silver",
    "slate", "spruce", "summit", "timber", "topaz", "velvet", "willow", "zephyr",
];

/// Fill `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::RandomSourceFailed)
}

/// Draw a uniform random `usize` in `0..upper` using rejection sampling.
fn uniform_index(upper: usize) -> Result<usize, CryptoError> {
    if upper == 0 || upper > 256 {
        return Err(CryptoError::InvalidInputLength);
    }
    let upper_u16 = u16::try_from(upper).map_err(|_| CryptoError::InvalidInputLength)?;
    let limit = (256u16 / upper_u16) * upper_u16;
    let mut byte = [0u8; 1];
    loop {
        fill_random(&mut byte)?;
        let v = u16::from(byte[0]);
        if v < limit {
            return Ok(usize::from(v % upper_u16));
        }
    }
}

/// Fisher-Yates shuffle over `slice` using unbiased CSPRNG indices.
fn shuffle_bytes(slice: &mut [u8]) -> Result<(), CryptoError> {
    if slice.len() <= 1 || slice.len() > 256 {
        return Ok(());
    }
    for i in (1..slice.len()).rev() {
        let j = uniform_index(i + 1)?;
        slice.swap(i, j);
    }
    Ok(())
}

/// Generate a high-entropy random password guaranteed to contain at least one
/// character from each enabled character class.
///
/// `length` must be in `12..=128`.
pub fn generate_random_password(
    length: usize,
    include_symbols: bool,
) -> Result<Zeroizing<String>, CryptoError> {
    if !(12..=128).contains(&length) {
        return Err(CryptoError::InvalidInputLength);
    }

    let mut pool = Vec::with_capacity(LOWER.len() + UPPER.len() + DIGITS.len() + SYMBOLS.len());
    pool.extend_from_slice(LOWER);
    pool.extend_from_slice(UPPER);
    pool.extend_from_slice(DIGITS);
    if include_symbols {
        pool.extend_from_slice(SYMBOLS);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(length));
    let classes: &[&[u8]] = if include_symbols {
        &[LOWER, UPPER, DIGITS, SYMBOLS]
    } else {
        &[LOWER, UPPER, DIGITS]
    };

    for class in classes {
        let idx = uniform_index(class.len())?;
        let ch = *class.get(idx).ok_or(CryptoError::PrimitiveError)?;
        out.push(ch);
    }

    while out.len() < length {
        let idx = uniform_index(pool.len())?;
        let ch = *pool.get(idx).ok_or(CryptoError::PrimitiveError)?;
        out.push(ch);
    }

    shuffle_bytes(out.as_mut_slice())?;
    let s = String::from_utf8(out.to_vec()).map_err(|_| CryptoError::PrimitiveError)?;
    Ok(Zeroizing::new(s))
}

/// Generate a memorable high-entropy passphrase suitable for a Master Password
/// or site login (e.g. `cedar-lantern-fold-quartz-4821!`).
///
/// `word_count` must be in `4..=10`.
pub fn generate_passphrase(word_count: usize) -> Result<Zeroizing<String>, CryptoError> {
    if !(4..=10).contains(&word_count) {
        return Err(CryptoError::InvalidInputLength);
    }

    let mut parts = Vec::with_capacity(word_count + 1);
    for _ in 0..word_count {
        let idx = uniform_index(WORDLIST.len())?;
        let word = *WORDLIST.get(idx).ok_or(CryptoError::PrimitiveError)?;
        parts.push(word);
    }

    // Append 4 unbiased random digits + 1 symbol for extra entropy and site policy compatibility.
    let mut suffix = String::with_capacity(5);
    for _ in 0..4 {
        let d = uniform_index(10)?;
        let digit = char::from_digit(
            u32::try_from(d).map_err(|_| CryptoError::PrimitiveError)?,
            10,
        )
        .ok_or(CryptoError::PrimitiveError)?;
        suffix.push(digit);
    }
    let sym_idx = uniform_index(PASSPHRASE_SYMBOLS.len())?;
    let sym = *PASSPHRASE_SYMBOLS
        .get(sym_idx)
        .ok_or(CryptoError::PrimitiveError)?;
    suffix.push(char::from(sym));

    let mut phrase = Zeroizing::new(parts.join("-"));
    phrase.push('-');
    phrase.push_str(&suffix);
    Ok(phrase)
}
