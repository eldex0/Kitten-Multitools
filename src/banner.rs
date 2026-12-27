pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn print() {
    println!();
    println!("  ███████╗██╗     ██████╗ ███████╗██╗  ██╗");
    println!("  ██╔════╝██║     ██╔══██╗██╔════╝╚██╗██╔╝");
    println!("  █████╗  ██║     ██║  ██║█████╗   ╚███╔╝ ");
    println!("  ██╔══╝  ██║     ██║  ██║██╔══╝   ██╔██╗ ");
    println!("  ███████╗███████╗██████╔╝███████╗██╔╝ ██╗");
    println!("  ╚══════╝╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝");
    println!("  Eldex Toolkit v{VERSION}  |  usage légal et autorisé uniquement");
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
