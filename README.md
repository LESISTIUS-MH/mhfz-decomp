# mhfz-decomp

An open-source, clean-room **matching C++ decompilation** project for **Monster Hunter Frontier ZZ** (PC x86, `mhfo.dll` / `mhfo-hd.dll`).

> **Legal / Clean-Room Policy:** This repository contains **zero** copyrighted Capcom assets, `.exe`/`.dll` binaries, or archives. Contributors must supply their own local `mhfo.dll` / `mhfo-hd.dll`.

## Quick Start

1. Extract your local `mhfo.dll` (or `mhfo-hd.dll`) from your Frontier ZZ client installation to:
   ```text
   orig/mhfz/mhfo.dll
   ```
2. Run `--discover` to print the verified SHA-256, MSVC linker version, and PE section layout so you can pin them into `config/mhfz/config.json`:
   ```bash
   python tools/split_pe.py --pe orig/mhfz/mhfo.dll --discover
   ```
3. Once `config/mhfz/config.json` and `symbols.txt` are populated, run `python tools/split_pe.py --pe orig/mhfz/mhfo.dll` to emit x86 COFF `.obj` targets + `objdiff.json`, then generate `build/mhfz/report.json` with `objdiff-cli` for [`bytematch.dev`](https://bytematch.dev).
