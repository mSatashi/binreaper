//! BinReaper — static binary triage.
//!
//! A fast first-pass triage tool for unknown binaries: identify the format,
//! compute entropy, surface packing indicators, list imports and suspicious
//! strings, and emit a suspicion score. Not a sandbox — it never executes the
//! sample.

mod analyze;

use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(name = "binreaper", version, about = "Static binary triage for PE/ELF/Mach-O")]
struct Cli {
    /// File(s) to analyze
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Emit machine-readable JSON instead of a human summary
    #[arg(long)]
    json: bool,
    /// Show the full extracted string list
    #[arg(long)]
    all_strings: bool,
}

fn print_human(r: &analyze::Report, all_strings: bool) {
    println!("┌─ {} ─────────────────────────", r.file);
    println!("│ format   : {}", r.format);
    println!("│ arch     : {}", r.arch);
    println!("│ size     : {} bytes", r.size);
    println!("│ sha256   : {}", r.sha256);
    println!("│ entropy  : {:.3} bits/byte", r.entropy);
    if let Some(e) = r.entry_point {
        println!("│ entry    : 0x{e:x}");
    }
    println!("│ verdict  : {} (score {}/100)", r.verdict, r.score);

    if !r.indicators.is_empty() {
        println!("├─ indicators");
        for i in &r.indicators {
            println!("│   ⚠ {i}");
        }
    }
    if !r.signatures.is_empty() {
        println!("├─ signatures");
        for s in &r.signatures {
            println!("│   · {s}");
        }
    }
    if !r.sections.is_empty() {
        println!("├─ sections");
        for s in &r.sections {
            println!(
                "│   {:<10} entropy {:.3}  {}{}",
                s.name,
                s.entropy,
                if s.rwx { "RWX " } else { "" },
                s.raw_size
            );
        }
    }
    if !r.imports.is_empty() {
        println!("├─ imports ({})", r.imports.len());
        for i in r.imports.iter().take(20) {
            println!("│   ↳ {i}");
        }
        if r.imports.len() > 20 {
            println!("│   … and {} more", r.imports.len() - 20);
        }
    }
    if !r.suspicious_strings.is_empty() {
        println!("├─ suspicious strings");
        for s in &r.suspicious_strings {
            println!("│   ! {s}");
        }
    }
    if all_strings {
        println!("├─ all strings");
        for s in &r.strings {
            println!("│   {s}");
        }
    }
    println!("└─");
}

fn main() {
    let cli = Cli::parse();
    for file in &cli.files {
        match analyze::analyze(file) {
            Ok(report) => {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    print_human(&report, cli.all_strings);
                }
            }
            Err(e) => eprintln!("error analyzing {}: {e}", file.display()),
        }
    }
}
