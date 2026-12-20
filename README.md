# IRPatcher

Keeps NVIDIA Instant Replay always on for the new **NVIDIA App** (replaces the old GeForce Experience).

Injects a hook DLL into `nvcontainer.exe` to patch the checks that disable Instant Replay.

> This tool exists for one reason — never missing a good clip. We do not condone piracy, DRM bypass, or recording of any protected media; use it responsibly and only for capturing your own gameplay.

## How it works

`hook.dll` is injected into the `nvcontainer.exe` (SPUser instance) and applies three patches:

1. **`GetWindowDisplayAffinity` hook** — always returns `WDA_NONE`, preventing overlay detection from disabling recording.
2. **`Module32FirstW` hook** — always returns `FALSE`, hiding process enumeration used to detect conflicting software.
3. **`nvd3dumx.dll` byte patch** — patches the Widevine L1 capability flag check that disables Instant Replay on protected content.

## Screenshots

| Everything off | Patch applied (session only) | Installed |
|:-:|:-:|:-:|
| ![Everything off](media/screenshot1.png) | ![Patch applied](media/screenshot2.png) | ![Installed](media/screenshot3.png) |

## Usage

Run `IRPatcher.exe` as **Administrator**.

| Toggle | Effect |
|--------|--------|
| **Current Session** | Turns the fix on or off for this session only — resets on reboot |
| **Start with Windows** | Registers or removes a scheduled task to silently auto-apply the fix on every login |

## Want to Ditch Instant Replay?

If you'd rather move off NVIDIA Instant Replay altogether, check out [foss-clipping-setup](https://github.com/Abosmra/foss-clipping-setup) — a guide for setting up a free and open-source clipping alternative.

## Building

**Requirements:**
- Visual Studio (with C++ x64 tools)
- CMake 3.20+
- [Microsoft Detours](https://github.com/microsoft/detours) (cloned in `Detours/`)

```cmd
cmake -B build -A x64
cmake --build build --config Release
```

This produces standalone, statically linked binaries in `bin/` (`IRPatcher.exe` with embedded `hook.dll`). The version is read from the root [`VERSION`](VERSION) file; updating `VERSION` on `main` automatically triggers the GitHub Actions release workflow.

Optional CMake flags (all `ON` by default):
- `-DIRP_PATCH_AFFINITY=OFF` — disable `GetWindowDisplayAffinity` hook
- `-DIRP_PATCH_MODULES=OFF` — disable `Module32First/Next` hooks
- `-DIRP_PATCH_NVD3DUMX=OFF` — disable `nvd3dumx.dll` byte patch
- `-DIRP_COPY_TO_BIN=OFF` — skip copying built binaries to `bin/`

## Credits

- [furyzenblade/ShadowPlay_Patcher](https://github.com/furyzenblade/ShadowPlay_Patcher) — for the binaries

## Notes

- **Instant Replay must be turned on and actively recording before applying the patch.** The patch targets the process that runs while recording is active — if Instant Replay is off or not yet running, the injection will have nothing to hook.
- Tested on Windows 11 with NVIDIA App.
- The patch is applied in-memory and does not modify any files on disk.
- The scheduled task runs the patcher at login with highest privileges so the injection works without a UAC prompt each time.
- On launch, `IRPatcher.exe` makes a single read-only HTTPS request to GitHub's Releases API (`api.github.com`) to check for newer versions and displays a clickable banner if an update is available.
