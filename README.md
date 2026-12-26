# ⚔️ BinReaper

> **Static binary triage** for PE, ELF and Mach-O — entropy, packing detection,
> imports, strings and a suspicion score. No sandbox, no execution.

BinReaper is the first tool you run on an unknown binary. In under a second it
identifies the format, measures entropy, flags packer/encryption indicators,
lists imports and suspicious strings, and gives you a verdict you can act on.

## Why it's "bizarre"

- **Packing detection without signatures** — it uses entropy, section layout,
  entry-point placement and import-count heuristics, not just name matching.
- A tiny built-in **signature matcher** (UPX, ASPack, Themida, VMProtect, …) as a
  stand-in for a full YARA engine.
- Suspicion is scored and explained — you can see *why* a sample got flagged.

## Quick start

```bash
cargo run --release -- ./suspicious.exe
cargo run --release -- ./suspicious.exe --json
cargo run --release -- ./suspicious.exe --all-strings   # dump every extracted string
```

Example output:

```
┌─ sample.exe ─────────────────────────
│ format   : PE
│ arch     : x86-64
│ entropy  : 7.61 bits/byte
│ verdict  : likely packed / malicious (score 85/100)
├─ indicators
│   ⚠ whole-file entropy > 7.0 (packed/encrypted?)
│   ⚠ entry point outside first section (packer stub?)
│   ⚠ few imports + high entropy (typical of packed binaries)
├─ signatures
│   · UPX packed
├─ sections
│   UPX0       entropy 0.000
│   UPX1       entropy 7.92
├─ suspicious strings
│   ! VirtualAllocEx
```

## What it reports

| Field | Meaning |
|-------|---------|
| `entropy` | Shannon entropy (bits/byte); >7.0 strongly suggests packing/encryption |
| `sections` | per-section entropy + RWX flag |
| `imports` | `dll!function` pairs (PE) / libraries (ELF) |
| `suspicious strings` | process-injection, command-exec and API calls in extracted strings |
| `signatures` | matched packer/protector markers |
| `score` | 0–100 suspicion score, with a human verdict |

## Limitations (and roadmap)

- Static only — it never executes the sample; dynamic behaviour needs a sandbox.
- Mach-O analysis is minimal.
- The signature matcher is intentionally tiny; swap in [YARA](https://virustotal.github.io/yara/)
  for production-scale rulesets.

## Security & legal

Educational/defensive tooling for malware analysis and incident response. Only
analyze samples you are authorised to handle.

## License

[MIT](LICENSE)
