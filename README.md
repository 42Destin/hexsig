<div align="center">

<img src="assets/demo.svg" width="100%" alt="hexsig demo"/>

<img src="https://img.shields.io/badge/Rust-0a0e14?style=for-the-badge&labelColor=0a0e14&logo=rust&logoColor=00ff9c"/>
<img src="https://img.shields.io/badge/engine-from_scratch-00ff9c?style=for-the-badge&labelColor=0a0e14"/>
<img src="https://img.shields.io/badge/~180_MB%2Fs-multithreaded-00d4ff?style=for-the-badge&labelColor=0a0e14"/>

**A YARA-style signature engine written from scratch: its own rule language, parser and multithreaded scanner.**

</div>

## Features

- **Rule language** with text strings (escapes, `nocase`), hex patterns, `??` wildcards and `[n]` jumps
- **Conditions**: `any`, `all`, `N of them`
- **Precise errors**: `rule error rules/bad.sig: line 3: bad hex byte ZZ`
- **Parallel scanning** of whole directory trees (symlinks are not followed), with offsets and a hex + ASCII preview of every hit
- **Exit codes** for scripting: `0` clean, `2` match, `1` error
- **Starter rule pack**: UPX, PE stub, process injection, anti-debug, encoded PowerShell, AES S-box, SHA-256 constants, EICAR test file

## Rule syntax

```
rule process_injection {
    meta: desc = "classic remote thread injection API set" severity = "high"
    strings:
        $alloc = "VirtualAllocEx"
        $write = "WriteProcessMemory"
        $thread = "CreateRemoteThread"
        $stub = { 4D 5A ?? ?? [4] 50 45 }
    condition: 3 of them
}
```

## Quick start

```bash
git clone https://github.com/42Destin/hexsig && cd hexsig
cargo build --release
./target/release/hexsig -r rules/ /path/to/samples
./target/release/hexsig -r rules/crypto.sig /usr/lib -q -t 8
```

## Architecture

```
src/
├── rule.rs   line-based parser: rules, meta, strings, hex atoms, conditions
├── scan.rs   anchored matcher: jumps to the first concrete byte, then verifies
└── main.rs   file discovery, worker pool, ordered report
```
