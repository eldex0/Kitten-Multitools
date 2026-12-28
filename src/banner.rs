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
    println!();
    for row in logo_rows() {
        println!("  {row}");
    }
    println!("  Kitten Multitools v{VERSION}  |  authorized and legal use only");
    println!();
    println!("  ⚠  LEGAL WARNING");
    println!("  ─────────────────────────────────────────────────────────────────────");
    println!("  This tool is for legal, educational use and AUTHORIZED penetration");
    println!("  testing only (your own systems or a written mandate).");
    println!("  Scanning, collecting data or simulating phishing on a third-party");
    println!("  system without authorization is illegal. You are solely responsible");
    println!("  for your actions.");
    println!("  ─────────────────────────────────────────────────────────────────────");
    println!();
}
