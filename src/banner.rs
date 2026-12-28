pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Mot affiché dans le logo ASCII (Kitten Multitools).
const LOGO_WORD: &str = "KITTEN";

/// Lettres 5×5 du logo (K, I, T, E, N).
const GLYPHS: [[&str; 5]; 5] = [
    ["█   █", "█  █ ", "███  ", "█  █ ", "█   █"],
    ["█████", "  █  ", "  █  ", "  █  ", "█████"],
    ["█████", "  █  ", "  █  ", "  █  ", "  █  "],
    ["█████", "█    ", "████ ", "█    ", "█████"],
    ["█   █", "██  █", "█ █ █", "█  ██", "█   █"],
];

fn glyph_index(c: char) -> usize {
    match c {
        'K' => 0,
        'I' => 1,
        'T' => 2,
        'E' => 3,
        _ => 4,
    }
}

pub fn logo_rows() -> Vec<String> {
    (0..5)
        .map(|row| {
            LOGO_WORD
                .chars()
                .map(|c| GLYPHS[glyph_index(c)][row])
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

pub fn print() {
    println!();
    for row in logo_rows() {
        println!("  {row}");
    }
    println!("  Kitten Multitools v{VERSION}  |  usage légal et autorisé uniquement");
    println!();
    println!("  ⚠  AVERTISSEMENT LÉGAL");
    println!("  ─────────────────────────────────────────────────────────────────────");
    println!("  Cet outil est réservé à un usage légal, éducatif et à des tests");
    println!("  d'intrusion AUTORISÉS par écrit (vos propres systèmes ou mandat).");
    println!("  Scanner, collecter ou simuler un phishing sur un système tiers sans");
    println!("  autorisation est illégal. Vous restez seul responsable de vos actes.");
    println!("  ─────────────────────────────────────────────────────────────────────");
    println!();
}
