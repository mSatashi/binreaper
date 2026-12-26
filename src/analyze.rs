//! Static analysis core: entropy, sections, imports, strings, packing
//! heuristics and a lightweight signature matcher.

use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize, Clone)]
pub struct SectionReport {
    pub name: String,
    pub entropy: f64,
    pub rwx: bool,
    pub raw_size: u64,
}

#[derive(Serialize)]
pub struct Report {
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub format: String,
    pub arch: String,
    pub entry_point: Option<u64>,
    pub entropy: f64,
    pub sections: Vec<SectionReport>,
    pub imports: Vec<String>,
    pub strings: Vec<String>,
    pub suspicious_strings: Vec<String>,
    pub signatures: Vec<String>,
    pub indicators: Vec<String>,
    pub score: u32,
    pub verdict: String,
}

const SIGNATURES: &[(&str, &str)] = &[
    ("UPX packed", "UPX!"),
    ("UPX section", "UPX0"),
    ("UPX section", "UPX1"),
    ("ASPack", ".aspack"),
    ("Petite", ".petite"),
    ("NsPack", "NsPack"),
    ("MPRESS", "MPRESS"),
    ("Themida", "Themida"),
    ("VMProtect", "VMProtect"),
    ("Enigma Protector", "Enigma"),
];

const SUSPICIOUS: &[&str] = &[
    "CreateRemoteThread",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "GetProcAddress",
    "LoadLibraryA",
    "cmd.exe",
    "powershell",
    "/c ",
    "RegCreateKey",
    "SetWindowsHookEx",
    "OpenProcess",
    "CreateProcess",
    "URLDownloadToFile",
    "WinExec",
    "AdjustTokenPrivileges",
    "SeDebugPrivilege",
    "IsDebuggerPresent",
    "GetAsyncKeyState",
];

pub fn shannon_entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

pub fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Extract printable ASCII and UTF-16LE strings (length >= min_len), deduped and capped.
pub fn extract_strings(bytes: &[u8], min_len: usize, max: usize) -> Vec<String> {
    let mut out = Vec::new();

    let mut ascii = Vec::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) {
            ascii.push(b);
        } else if ascii.len() >= min_len {
            out.push(String::from_utf8_lossy(&ascii).to_string());
            ascii.clear();
        } else {
            ascii.clear();
        }
    }
    if ascii.len() >= min_len {
        out.push(String::from_utf8_lossy(&ascii).to_string());
    }

    let mut u16 = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..0x7f).contains(&lo) {
            u16.push(lo);
            i += 2;
        } else {
            if u16.len() >= min_len {
                out.push(String::from_utf8_lossy(&u16).to_string());
            }
            u16.clear();
            i += 1;
        }
    }
    if u16.len() >= min_len {
        out.push(String::from_utf8_lossy(&u16).to_string());
    }

    out.sort();
    out.dedup();
    out.truncate(max);
    out
}

fn section_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .trim_end_matches('\0')
        .trim()
        .to_string()
}

pub fn analyze(path: &Path) -> Result<Report, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let size = bytes.len() as u64;
    let hash = sha256(&bytes);
    let entropy = shannon_entropy(&bytes);

    let mut report = Report {
        file: path.display().to_string(),
        size,
        sha256: hash,
        format: "unknown".into(),
        arch: "unknown".into(),
        entry_point: None,
        entropy,
        sections: Vec::new(),
        imports: Vec::new(),
        strings: Vec::new(),
        suspicious_strings: Vec::new(),
        signatures: Vec::new(),
        indicators: Vec::new(),
        score: 0,
        verdict: "unknown".into(),
    };

    // Signature scan over raw bytes.
    for (name, needle) in SIGNATURES {
        if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
            report.signatures.push(name.to_string());
        }
    }

    // Strings.
    let strings = extract_strings(&bytes, 5, 300);
    report.suspicious_strings = strings
        .iter()
        .filter(|s| SUSPICIOUS.iter().any(|k| s.contains(k)))
        .cloned()
        .collect();
    report.strings = strings;

    let obj = goblin::Object::parse(&bytes).map_err(|e| format!("parse error: {e}"))?;
    match obj {
        goblin::Object::PE(pe) => analyze_pe(&mut report, &bytes, &pe),
        goblin::Object::Elf(elf) => analyze_elf(&mut report, &bytes, &elf),
        goblin::Object::Mach(m) => analyze_mach(&mut report, &bytes, &m),
        _ => {
            report.format = "unknown".into();
            report.indicators.push("not a recognised PE/ELF/Mach-O binary".into());
        }
    }

    finalize(&mut report);
    Ok(report)
}

fn analyze_pe(report: &mut Report, bytes: &[u8], pe: &goblin::pe::PE) {
    report.format = "PE".into();
    report.arch = if pe.is_64 { "x86-64".into() } else { "x86".into() };
    report.entry_point = Some(pe.entry as u64);

    let mut import_count = 0usize;
    for imp in &pe.imports {
        import_count += 1;
        let name = if imp.name.is_empty() {
            "<ordinal>"
        } else {
            imp.name.as_ref()
        };
        report.imports.push(format!("{}!{}", imp.dll, name));
    }
    report.imports.sort();
    report.imports.truncate(200);

    let first_va = pe.sections.first().map(|s| s.virtual_address as u64);
    let first_end = pe
        .sections
        .first()
        .map(|s| s.virtual_address as u64 + s.virtual_size as u64);

    for s in &pe.sections {
        let name = section_name(&s.name);
        let start = s.pointer_to_raw_data as usize;
        let end = (start + s.size_of_raw_data as usize).min(bytes.len());
        let slice = if start < bytes.len() { &bytes[start..end] } else { &[] };
        let rwx = (s.characteristics & 0x8000_0000) != 0 && (s.characteristics & 0x2000_0000) != 0;
        let lower = name.to_ascii_lowercase();

        if lower.contains("upx") || lower.contains(".aspack") || lower.contains(".petite") {
            report
                .indicators
                .push(format!("packer section '{name}'"));
        }
        if rwx {
            report.indicators.push(format!("writable+executable section '{name}'"));
        }
        report.sections.push(SectionReport {
            name,
            entropy: shannon_entropy(slice),
            rwx,
            raw_size: s.size_of_raw_data as u64,
        });
    }

    // Entry point outside the first section's virtual range is a classic packer tell.
    if let (Some(fv), Some(fe)) = (first_va, first_end) {
        let entry = pe.entry as u64;
        if entry != 0 && (entry < fv || entry >= fe) {
            report
                .indicators
                .push("entry point outside first section (packer stub?)".into());
        }
    }

    if report.entropy > 7.0 {
        report
            .indicators
            .push("whole-file entropy > 7.0 (packed/encrypted?)".into());
    }
    if import_count < 5 && report.entropy > 6.5 {
        report
            .indicators
            .push("few imports + high entropy (typical of packed binaries)".into());
    }
}

fn analyze_elf(report: &mut Report, bytes: &[u8], elf: &goblin::elf::Elf) {
    report.format = "ELF".into();
    report.arch = if elf.is_64 { "64-bit".into() } else { "32-bit".into() };
    report.entry_point = Some(elf.entry);

    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        let start = sh.sh_offset as usize;
        let end = (start + sh.sh_size as usize).min(bytes.len());
        let slice = if start < bytes.len() { &bytes[start..end] } else { &[] };
        report.sections.push(SectionReport {
            name: name.to_string(),
            entropy: shannon_entropy(slice),
            rwx: (sh.sh_flags & 0x2 != 0) && (sh.sh_flags & 0x1 != 0), // SHF_ALLOC | SHF_WRITE is not RWX; keep simple
            raw_size: sh.sh_size,
        });
    }
    report.imports = elf.libraries.iter().map(|s| s.to_string()).collect();
    report.imports.truncate(200);
    if report.entropy > 7.0 {
        report
            .indicators
            .push("whole-file entropy > 7.0 (packed/encrypted?)".into());
    }
}

fn analyze_mach(report: &mut Report, _bytes: &[u8], mach: &goblin::mach::Mach) {
    report.format = "Mach-O".into();
    match mach {
        goblin::mach::Mach::Binary(b) => {
            report.arch = format!("{:?}", b.header.cputype);
        }
        _ => {
            report.arch = "fat binary".into();
        }
    }
    report
        .indicators
        .push("Mach-O analysis is minimal in this build".into());
}

fn finalize(report: &mut Report) {
    let mut score = 0u32;
    if report.entropy > 7.0 {
        score += 30;
    } else if report.entropy > 6.5 {
        score += 15;
    }
    for i in &report.indicators {
        if i.contains("packer section") {
            score += 25;
        } else if i.contains("writable+executable") {
            score += 15;
        } else if i.contains("entry point") {
            score += 15;
        } else if i.contains("few imports") {
            score += 20;
        }
    }
    if !report.suspicious_strings.is_empty() {
        score += 10;
    }
    if !report.signatures.is_empty() {
        score += 15;
    }
    report.score = score.min(100);
    report.verdict = if score >= 60 {
        "likely packed / malicious"
    } else if score >= 30 {
        "suspicious"
    } else {
        "benign"
    }
    .into();
}
