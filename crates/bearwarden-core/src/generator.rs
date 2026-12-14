// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Password and passphrase generation shared by every client.
//!
//! Generation uses rejection sampling to avoid modulo bias and always includes
//! at least one character from each class. It never derives from the master
//! password, so generated secrets cannot be predicted from vault metadata.

/// Smallest generated password length. Shorter values are clamped.
pub const MIN_PASSWORD_LENGTH: usize = 12;
/// Largest generated password length. Longer values are clamped.
pub const MAX_PASSWORD_LENGTH: usize = 128;
/// Default number of words in a passphrase.
pub const DEFAULT_PASSPHRASE_WORDS: usize = 10;
/// Smallest passphrase length. Shorter values are clamped.
pub const MIN_PASSPHRASE_WORDS: usize = 10;
/// Largest passphrase length. Longer values are clamped.
pub const MAX_PASSPHRASE_WORDS: usize = 24;

pub fn generate_password(length: usize) -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?/";
    const ALL: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+[]{};:,.?/";

    let length = length.clamp(12, 128);
    let mut out = String::with_capacity(length);
    // Guarantee one character from each class, then fill from the full set.
    for set in [UPPER, LOWER, DIGITS, SYMBOLS] {
        out.push(char::from(random_choice(set)));
    }
    while out.len() < length {
        out.push(char::from(random_choice(ALL)));
    }
    let mut chars: Vec<char> = out.chars().collect();
    shuffle(&mut chars);
    chars.into_iter().collect()
}

pub fn generate_passphrase(words: usize) -> String {
    // A fixed 256-word list gives exactly 8 bits per word. The default
    // 10 words is ~80 bits; use more words for higher-value accounts.
    /// A fixed 256-word list: exactly 8 bits of entropy per word.
    const WORDLIST: &[&str] = &[
        "acorn", "amber", "anchor", "apple", "arrow", "aspen", "atlas", "aurora", "badger",
        "bamboo", "beacon", "beetle", "birch", "bison", "blossom", "breeze", "brook", "cactus",
        "canyon", "cedar", "cinder", "citrus", "clover", "comet", "coral", "cosmos", "cotton",
        "crimson", "crystal", "cypress", "dahlia", "dawn", "delta", "desert", "dolphin", "dune",
        "eagle", "echo", "ember", "emerald", "falcon", "fern", "fjord", "flame", "flint", "forest",
        "fossil", "frost", "galaxy", "garden", "gecko", "glacier", "glade", "granite", "grove",
        "harbor", "hawk", "hazel", "heron", "hickory", "hill", "hollow", "horizon", "iceberg",
        "indigo", "island", "ivory", "jade", "jasper", "jungle", "juniper", "kestrel", "keystone",
        "lagoon", "lantern", "lark", "lava", "leaf", "lichen", "lilac", "lily", "lunar", "lynx",
        "magnet", "mango", "maple", "marble", "meadow", "mesa", "meteor", "mint", "mist", "moon",
        "moss", "mountain", "myrtle", "nectar", "night", "north", "oak", "oasis", "ocean", "olive",
        "onyx", "opal", "orchid", "otter", "owl", "panda", "pebble", "pelican", "pepper", "petal",
        "pine", "plum", "polar", "pond", "poppy", "prairie", "prism", "quartz", "quill", "rain",
        "raven", "reef", "ridge", "river", "robin", "rock", "rose", "ruby", "sage", "sand",
        "sapphire", "sequoia", "shadow", "shell", "silver", "sky", "slate", "snow", "solar",
        "sparrow", "spruce", "star", "stone", "storm", "stream", "summit", "sun", "swan", "tide",
        "tiger", "timber", "topaz", "trail", "tulip", "tundra", "turtle", "twilight", "valley",
        "vapor", "velvet", "vine", "violet", "vista", "void", "willow", "wind", "wolf", "wren",
        "yarrow", "zenith", "almond", "alpine", "antler", "apricot", "arbor", "arch", "arctic",
        "aster", "autumn", "basalt", "bay", "beach", "bell", "berry", "bloom", "blue", "bolt",
        "boulder", "bramble", "brick", "bridge", "bright", "bronze", "bubble", "bud", "butter",
        "cabin", "cairn", "calm", "candle", "canoe", "cape", "castle", "cave", "chalk", "cherry",
        "chestnut", "clay", "cliff", "cloud", "coast", "cobalt", "copper", "cove", "crane",
        "creek", "crest", "crow", "crown", "daisy", "dale", "deer", "dew", "dove", "dragon",
        "drum", "dusk", "earth", "east", "elm", "estuary", "fable", "feather", "field", "finch",
        "fire", "fish", "flax", "flower", "fog", "fox", "fruit", "gale", "gem", "glow", "goose",
        "gorge", "grape", "grass", "green", "gull", "hail", "hare",
    ];
    let count = words.clamp(10, 24);
    (0..count)
        .map(|_| WORDLIST[random_choice_index(WORDLIST.len())])
        .collect::<Vec<_>>()
        .join("-")
}

fn random_choice(set: &[u8]) -> u8 {
    set[random_choice_index(set.len())]
}

fn random_choice_index(len: usize) -> usize {
    // Rejection sampling avoids modulo bias.
    let limit = 256 - (256 % len);
    loop {
        let mut byte = [0u8; 1];
        if getrandom::fill(&mut byte).is_err() {
            panic!("secure random generator failed");
        }
        if (byte[0] as usize) < limit {
            return (byte[0] as usize) % len;
        }
    }
}

fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = random_choice_index(i + 1);
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PASSWORD_LENGTH, generate_passphrase, generate_password};

    #[test]
    fn password_has_requested_length_and_every_class() {
        for length in [12, 20, 64, MAX_PASSWORD_LENGTH, 500] {
            let password = generate_password(length);
            assert_eq!(
                password.chars().count(),
                length.clamp(12, MAX_PASSWORD_LENGTH)
            );
            assert!(password.chars().any(|c| c.is_ascii_uppercase()));
            assert!(password.chars().any(|c| c.is_ascii_lowercase()));
            assert!(password.chars().any(|c| c.is_ascii_digit()));
            assert!(password.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn clamps_small_lengths() {
        assert_eq!(generate_password(1).chars().count(), 12);
        assert_eq!(generate_password(0).chars().count(), 12);
    }

    #[test]
    fn passwords_are_not_repeated() {
        let a = generate_password(32);
        let b = generate_password(32);
        assert_ne!(a, b);
    }

    #[test]
    fn passphrase_word_count_is_clamped() {
        assert_eq!(generate_passphrase(1).split('-').count(), 10);
        assert_eq!(generate_passphrase(12).split('-').count(), 12);
        assert_eq!(generate_passphrase(100).split('-').count(), 24);
    }
}
