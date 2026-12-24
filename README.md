# vanillaloader

A minimal, zero-dependency 32-bit Win32/Wine `dlls.txt` chainloader for World of Warcraft 1.12.1 (`WoW.exe`).

Built for Linux (`umu-run`, Steam Proton, `wine-cachyOS`, Wine) and Windows as a lightweight alternative to `VanillaFixes.exe` — without `VfPatcher.dll` timer hooks, DXVK self-tests, or `dlls.txt.cache` consent prompts.

## Features

- **Zero dependencies:** Pure Rust (`std` + Win32 `kernel32`/`user32` FFI).
- **Non-invasive:** Leaves `WoW.exe` completely unmodified so launcher checksum verification stays clean.
- **Simple `dlls.txt` format:** Reads `dlls.txt` from the game directory, ignoring blank lines, `#` comments, and case-insensitive duplicates.
- **Clean injection:** Spawns `WoW.exe` with `CREATE_SUSPENDED`, injects each DLL via `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread(LoadLibraryA)`, then calls `ResumeThread` and exits.

## Usage

1. Place `vanillaloader.exe` in your WoW 1.12.1 folder next to `WoW.exe`.
2. Create or edit `dlls.txt` in the same folder:
   ```text
   # Enabled DLL mods (one per line)
   nampower.dll
   UnitXP_SP3.dll
   ```
3. Run `vanillaloader.exe` (or `vanillaloader.exe CustomExe.exe` to target a different executable).

## Building on Linux (CachyOS / Arch)

Install the 32-bit MinGW toolchain and Rust target:

```bash
sudo pacman -S mingw-w64-gcc
rustup target add i686-pc-windows-gnu
```

Build the 32-bit Windows binary:

```bash
./scripts/build-win32.sh
```

Output: `target/i686-pc-windows-gnu/release/vanillaloader.exe`

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --target i686-pc-windows-gnu -- -D warnings
cargo test
```

## License

MIT
