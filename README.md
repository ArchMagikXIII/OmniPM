# OmniPackageManager (`omni`)

Cross-distro Linux package manager translator/resolver.

Omni detects your host distro, finds the equivalent package across Debian/Arch(AUR)/Fedora/Void ecosystems, and installs it with the native package manager. If no equivalent exists, it can fall back to a source build.

## Quick start

```bash
git clone https://github.com/ArchMagikXIII/OmniPM.git
cd OmniPM
python3 -m omni search ripgrep
python3 -m omni install ripgrep
```

## Goals

- **Built from source on any system**: plain Python 3 (standard library only) with optional `pip` install.
- **Cross-distro translation**: maps package names between Debian/Ubuntu (`apt`/`.deb`), Arch (`pacman`/AUR/`yay`), Fedora (`dnf`/RPM), and Void Linux (`xbps`).
- **System-aware**: detects the host distro and chooses the appropriate native package manager.
- **Repo-backed discovery**: uses Repology as a cross-distro package index (covers Debian, Arch, AUR, Fedora, Void and more) plus a built-in local mapping table for common packages.

## Supported ecosystems

| Family | Package managers / formats | Repo coverage (via Repology) |
|---|---|---|
| Debian/Ubuntu | `apt`, `apt-get`, `.deb` | Debian, Ubuntu |
| Arch | `pacman`, `yay`/`paru`, AUR | Arch, AUR |
| Fedora | `dnf`, `yum`, RPM | Fedora |
| Void Linux | `xbps-install` | Void |

## Install / Run from source

### Run directly (no install)

```bash
git clone <your-repo-url> OmniPackageManager
cd OmniPackageManager
python3 -m omni detect
```

Or use the wrapper script:

```bash
./scripts/omni detect
```

### Install locally (editable)

```bash
python3 -m pip install --user -e .
omni detect
```

### Build/install with Make

```bash
make detect
make install-local
```

## Usage

### Simple syntax

```bash
# Search all supported repos (Debian/Arch/AUR/Fedora/Void)
omni search <package>

# Auto-translate to your distro and install with the native package manager
omni install <package>
```

### Detect your system

```bash
omni detect
```

Shows the detected OS, distro family, and available package managers.

### Search across repos

```bash
omni search ripgrep
omni search openssl --to fedora      # filter to one family
omni search ripgrep --local          # search local/native package manager (incl. AUR helpers)
```

### Translate a package name

Translate a package name to the native package for your current system:

```bash
omni translate libssl-dev
```

Translate from a specific source ecosystem to a specific target:

```bash
omni translate libssl-dev --from deb --to arch
omni translate openssl-devel --from fedora --to debian
omni translate firefox --from apt --to xbps
```

Choose a package profile (useful for library packages):

```bash
omni translate openssl --from arch --to debian --profile dev      # prefers -dev/-devel
omni translate openssl --from arch --to debian --profile runtime  # prefers runtime libs
```

Offline mode (local mappings only, no network):

```bash
omni translate libssl-dev --from deb --to arch --offline
```

Machine-readable output:

```bash
omni detect --json
omni translate libssl-dev --from deb --to arch --json
```

### Show cross-distro info for a package/project

```bash
omni info libcurl
```

### List/search built-in mappings

```bash
omni mappings
omni mappings openssl
omni mappings fd --json
```

### Resolve and install using the native package manager

`omni install` resolves the package name for your system, shows the native install command, and (optionally) executes it.

```bash
omni install libssl-dev --from deb
omni install openssl --yes
```

Notes:
- On Arch, if a package is AUR-only and `yay`/`paru` is available, `omni` will prefer the AUR helper.
- Automatic execution uses your system's package manager (may prompt for `sudo`).

## How translation works

1. **Local mappings** (`omni/mappings.py` + optional `data/mappings.json` / `~/.config/omnipkg/mappings.json`) for common name differences (e.g. `libssl-dev` <-> `openssl-devel`).
2. **Repology lookup** (when online) to find the canonical project and the corresponding package name in the target distro repos (Debian/Arch/AUR/Fedora/Void).
3. **Heuristic fallback** when no confirmed mapping exists (shows a warning so you can verify).

## Configuration

You can add your own mappings without modifying source code:

`~/.config/omnipkg/mappings.json`

```json
{
  "canonical": {
    "myproject": {
      "description": "Example mapping",
      "debian": ["myproject-dev"],
      "arch": ["myproject"],
      "fedora": ["myproject-devel"],
      "void": ["myproject-devel"]
    }
  }
}
```

Advanced profile-aware schema (optional):

```json
{
  "canonical": {
    "libexample": {
      "description": "Example library",
      "debian": {"dev": ["libexample-dev"], "runtime": ["libexample1"]},
      "arch": {"dev": ["example"], "runtime": ["example"]},
      "fedora": {"dev": ["libexample-devel"], "runtime": ["libexample"]}
    }
  }
}
```

## Project layout

```text
omni/           # Python package (CLI, detection, repology client, translation)
data/           # Optional local mapping data
scripts/omni    # Source-checkout wrapper script
tests/          # Unit tests
```

## Limitations (MVP)

- Package name translation is not always 1:1 (binary vs source packages, split packages, different naming conventions).
- Repology provides cross-distro index data, but not every package/repo is perfectly represented.
- Installing packages still depends on the native package manager and your system's configured repos.

## License

MIT (add a LICENSE file if you plan to distribute). 
