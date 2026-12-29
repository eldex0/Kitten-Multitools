pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Word shown in the ASCII logo (Kitten Multitools).
const LOGO_WORD: &str = "KITTEN";

/// 5×5 letters of the logo (K, I, T, E, N).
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
    eprintln!();
    for row in logo_rows() {
        eprintln!("  {row}");
    }
    eprintln!("  Kitten Multitools v{VERSION}  |  Made by KittenCode x eldex0");
    eprintln!("  Authorized and legal use only");
    eprintln!();
    eprintln!("  ⚠  LEGAL WARNING");
    eprintln!("  ─────────────────────────────────────────────────────────────────────");
    eprintln!("  This tool is for legal, educational use and AUTHORIZED penetration");
    eprintln!("  testing only (your own systems or a written mandate).");
    eprintln!("  Scanning, collecting data or simulating phishing on a third-party");
    eprintln!("  system without authorization is illegal. You are solely responsible");
    eprintln!("  for your actions.");
    eprintln!("  ─────────────────────────────────────────────────────────────────────");
    eprintln!();
}
