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
git clone https://github.com/ArchMagikXIII/OmniPM.git
cd OmniPM
python3 -m omni detect
```

Or use the wrapper script:

```bash
./scripts/omni detect
```

### Install with pipx (recommended)

On Arch/Fedora, system Python is externally managed (PEP 668), so `pip install --user` is blocked. Use pipx from the clone:

```bash
git clone https://github.com/ArchMagikXIII/OmniPM.git
cd OmniPM
pipx install .
omni detect
```

For development, reinstall editable after pulling changes:

```bash
pipx install -e . --force
```

### Install locally (editable, where pip policy allows)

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
- `omni install --dry-run` shows the translation without installing.
- `omni install --to <other-distro>` is preview-only; installs run for the detected host system.

### Update, setup, remove, and convert

```bash
omni update                    # whole-system update (topgrade-style): self, system packages, .pacnew config merge, Flatpak user/system, Snap, pipx, npm globals, tldr, fwupd firmware, micro/OpenCode plugins, Ollama models, converted packages; ends with a per-step summary
omni self-update               # update Omni itself: git pull in a checkout; on OmniOS, the omnipm package from the signed repos (-y to skip prompt)
omni setup                     # install common build tools for source builds
omni remove                    # list tracked installs (source builds + converted packages, and the OmniOS DB on OmniOS)
omni remove <pkg> --root /target --dry-run  # OmniOS: show an OmniOS-DB removal without doing it
omni remove -U recent          # remove the last tracked install
omni versions ripgrep          # list versions across Debian/Arch/Fedora/Void
omni upgrade --plan            # OmniOS: show the rolling upgrade plan (no changes)
omni upgrade --adopt           # OmniOS (legacy manifest mode): record the current install as generation 0
omni upgrade -y                # OmniOS: rolling upgrade to newest versions in signed repos
omni upgrade --rollback        # OmniOS: restore the DB and generation marker from the last backup
omni repo add /opt/omnios/repo     # add a local repo directory (or an https:// repo) to /etc/omni/repos.conf
omni repo list                     # show configured OmniOS repos with their kind (local/https/insecure)
omni repo remove /opt/omnios/repo  # drop one repo entry
omni upgrade --key                # generate a release signing keypair, trust its public half
omni upgrade --key release.pub --repo https://host/omni  # trust a release key, then plan/fetch from that repo
omni convert package.deb --install  # convert a .deb into a native Arch package and install it
omni convert package.rpm --install  # convert an RPM into a native Arch package and install it
omni convert package.xbps --install # convert a Void package into a native Arch package and install it
omni install sl --xbps              # fetch a Void package by name, convert, and install
omni convert package.pkg.tar.zst    # reverse: convert an Arch package into a .deb (--install uses dpkg when present)
omni convert package.pkg.tar.zst --target rpm  # reverse: convert an Arch package into an .rpm
omni convert package.deb --target rpm   # cross: Deb -> RPM via Arch pivot (CI checks with real rpm)
omni convert package.rpm --target deb   # cross: RPM -> Deb via Arch pivot (CI checks with real dpkg)
omni convert package.deb --target omni  # build an Omni-native package (.omni.tar.zst)
omni convert package.deb --target omni --install  # build and install with the native database
omni convert package.deb --target omnios  # build an OmniOS .omni (.PKGINFO + optional .INSTALL)
omni convert package.deb --target omnios --install --root /target  # convert and install into an OmniOS root
omni install package.deb  # on OmniOS: converts to .omni and installs into /var/lib/omni
omni convert sl --arch              # fetch an Arch package by name (CachyOS repos first, then Arch), convert it to .deb
omni install sl --arch              # fetch by name, convert to host format (.deb/.rpm), install
omni install cliamp --aur            # fetch from AUR by name, build from source, and install
omni install package.deb       # same conversion flow, via install
omni install package.rpm       # RPM conversion flow, via install
omni install https://example.com/package.deb  # download, convert, and install
omni install fortunes-debian-hints --deb  # fetch by name from Debian, convert, install
omni install fortunes-debian-hints  # auto: no Arch equivalent -> fetch Debian .deb, convert, install
```

## How translation works

1. **Exact local package check** (for host installs): asks the native manager/AUR helper for the exact package before using ranked search results.
2. **Local mappings** (`omni/mappings.py` + bundled `omni/data/mappings.json` / `~/.config/omnipkg/mappings.json`) for common name differences (e.g. `libssl-dev` <-> `openssl-devel`). Fuzzy mapping matches are reported as medium confidence.
3. **Repology lookup** (when online and cached) to find the canonical project and the installable **binary** package name in the target distro repos (Debian/Arch/AUR/Fedora/Void). Stable release repos are preferred over unstable/rawhide/backports.
4. **Foreign package conversion** when the input is a `.deb`/`.rpm` file or URL (`omni install <file.deb|file.rpm>`), when requested by name (`omni install <pkg> --deb`, fetched from Debian’s pool), or automatically when a package has no Arch equivalent: builds a native Arch package with mapped dependencies and installs it through pacman.
5. **Source-build fallback** when no verified native equivalent exists, or directly with `omni install -U <url>`.
6. **Heuristic result** for display/translation output when nothing is confirmed; install treats this as unresolved rather than passing a guessed name to the host manager.

### OmniOS rolling releases

On OmniOS, `omni upgrade` is the rolling system upgrade: it updates every installed package to the newest version available in the signed repos (the same plan `omni update` applies), with no fixed releases or generations to move between. Remote repo indexes are re-fetched and signature-verified on every run (no stale multi-hour cache), a best-effort read-only Btrfs snapshot is taken before applying, and each completed run is recorded in `/etc/omni/rolling.json`. `--plan` prints the upgrade list without changing anything. The legacy signed-manifest generation flow (`manifest.json` + detached signature, generation chain checks, `--rollback`) remains available explicitly with `--manifest` for offline/installer use; it is no longer the default upgrade path. On OmniOS, omni itself is the `omnipm` system package: `omni self-update` installs it from the signed rolling repos (same privileged path as `omni update`), so the installed system copy updates itself with no OmniPM checkout needed; `omni update`/`omni upgrade` plans include omnipm too. Pip/pipx self-update stays disabled on the live OmniOS system (never overwrite the system copy with a foreign wheel).

The repo must publish `manifest.json` and one detached signature file (`manifest.json.minisig`, `.asc`, `.gpg` or `.sig`) side by side. `omni upgrade --key release.pub` installs a release key into `<root>/etc/omni/keys` (accepted suffixes: `.asc .gpg .kbx .key .pem .pub`, mode 0644), after which the manifest is verified against it before any package is downloaded. With no file argument, `omni upgrade --key` generates a 4096-bit RSA keypair itself: the private key lands in the current directory as `omnios-release.pem` (mode 0600) and its public half is trusted from `<root>/etc/omni/keys/omnios-release.pub`; the command prints the exact `openssl dgst -sha256 -sign …` line to sign a release `index.txt` with it. Write real paths in place of the placeholders shown here — in bash and fish `<file` is a redirection, not a placeholder. Without a trusted key `omni upgrade` refuses to run and names the key directory, the accepted suffixes and the signature files it expects.

In `--manifest` mode the plan prints the current and target generation/commit, the manifest digest, package upgrades, new packages, kernel change, `/boot` free space and any reboot reasons (glibc/systemd/kernel). `--plan` stops there. Applying a manifest upgrade backs up `/var/lib/omni/installed.json` and `/etc/omni/generation.json` under `/var/lib/omni/upgrade-backups/`, takes a best-effort read-only Btrfs snapshot when it is upgrading the real root, installs the verified packages, and only then records the new generation in `/etc/omni/generation.json`. Downgrades are refused unless `--force` is passed, and a manifest whose `min_omnipm_version` exceeds the running OmniPM is refused. `--rollback` restores the DB and generation marker from the recorded backup; it does not delete files already installed.

On OmniOS, system-changing `omni` commands (`install`, `remove`, `update`, `upgrade`, `repo add/remove`) use `sudo` automatically when run as a normal user on the live root. Package updates (rolling) and legacy manifest upgrades resolve and install dependencies, and can replace a file owned by another package or an unowned file with a warning; ownership moves to the installing package. Directory replacement is still refused, and `--force` remains available for explicit installs.

## Omni-native package groundwork

`omni/native.py` defines an Omni-native package format (`.omni.tar.zst` with `.omni-meta.json` recording name, version, arch, dependencies, provides/conflicts, scriptlets, source provenance and the owned file list, including directories) plus an installed-package database (`/var/lib/omnipkg/installed-db.json` for installs into `/`, `~/.local/share/omnipkg/installed-db.json` for other roots) for file ownership, conflict checks, install and remove. Native installs verify every payload file against the metadata SHA256, refuse to overwrite files that no Omni package owns, reject destinations that would leave the install root through a symlinked directory, and roll back on failure. Upgrades remove orphaned old files, removals keep modified files, and scriptlets run only for real `/` installs. Scriptlet bodies run inside a shell function with pacman-style arguments (`$1` new version, `$2` old version on upgrades); a failed pre scriptlet aborts, and a failed post install/upgrade scriptlet rolls the install back and reports an error. A failed post-remove scriptlet prints a warning; the removal still succeeds. `omni remove` checks the Omni-native database as well as converted-install records, and removes both when a name is present in both.

Omni-native packages are **trusted input**. The payload hashes prove that the archive matches its own metadata, not who built it. Installing a `.omni` package into `/` runs its scriptlets as root. Omni has no signature or pinned-digest check for `.omni` packages yet, so only install files you trust.

Dependency checks look at the native database, the host package manager when one is present, and base-system provides. A missing dependency stops a native install unless `--force` is given. `--force` overrides missing dependencies only; it never bypasses file conflicts or overwrites unowned files. Put base-system names in `base-provides.json` beside the installed database (a JSON list, or `{"provides": [...]}`), or in the database's `base_provides` list. Run `omni base-provides --db /var/lib/omnipkg/installed-db.json` (or `--output PATH`) to write that file from installed host packages. Use `--root PATH` to read the installed package databases under another root (for example a build root) instead of the host; dpkg listing includes only packages whose status is `installed`.

`omni convert <file> --target omni` builds an Omni package from a `.deb`, `.rpm`, `.xbps` or Arch package. When the host has no native package manager, `install_mode()` returns `omni-native`, and convert/install commands with `--install` use the `.omni` format and native database instead of a host manager. `omni update` lists installed Omni-native packages at the start and in its summary before asking for confirmation, but it does not upgrade them yet. On OmniOS, `.omni` packages installed into the OmniOS database (`/var/lib/omni/installed.json`) are upgraded from the configured OmniOS repos by `omni update`. Packages that are part of the OmniOS base system (exact names `glibc`, `glibc-common`, `filesystem`, and any package claiming to `provides=` one of them) are skipped as dependencies even if present in a repo. An explicit install of one is refused by default; pass `omni install --allow-base <name|file.omni>` to replace or update it (base packages still refuse `provides=` spoofing). `omni update` upgrades installed base packages from the configured repos without the flag, and legacy signed `omni upgrade --manifest` manifests may carry them. `omni remove` still refuses to remove base packages.

Remote OmniOS repos require a detached index signature verified against `/etc/omni/keys/` (`index.txt.minisig`, `.asc`, `.gpg`, or `.sig`) and inline `<sha256>  <file>.omni` digests inside the signed `index.txt` by default (unsigned `SHA256SUMS` sidecars are not trusted). `scripts/sign-repo.py <repo-dir> --key release.pem [--pubkey release.pub]` builds that signed index for a directory of `.omni` files; publish `index.txt`, `index.txt.sig` and the `.omni` files together (a GitHub release URL such as `https://github.com/<owner>/<repo>/releases/download/<tag>` works as a repo URL, and `omni` follows the asset redirect) and trust the public key on each system with `omni upgrade --key release.pub`. Without a signature and trusted key the repo is refused, and the error prints both remedies (sign the index, or set `OMNI_ALLOW_UNSIGNED_REPOS=1`). Cached remote repos are re-verified before reuse and on offline fallback; the per-package digests are memoised in `.hashes.json` by size and mtime so a 175 MB kernel is not re-hashed on every run. When the signed `index.txt` also carries one JSON metadata line per package (`scripts/sign-repo.py` writes them automatically; see `_parse_index_meta`), repo syncs become **lazy**: only `index.txt` and its signature are downloaded, the metadata is cached in the repo cache as `.meta.json`, and a package is fetched only when an install or upgrade plan actually needs it. Without metadata lines omni falls back to mirroring every package, and `OMNI_EAGER_REPO=1` forces that behaviour. Repo and package downloads run concurrently (default `min(4, cpu_count)`, override with `OMNI_DOWNLOAD_JOBS=N`), each package is retried up to 3 times with backoff on transient failures, the signature flavour that worked last time is tried first, failures are reported per package, and nothing is accepted without a matching SHA256. Set `OMNI_ALLOW_UNSIGNED_REPOS=1` only for explicit local/testing opt-out when no keys or `OMNI_REQUIRE_*` flags are set. Direct `https://` package URLs with no expected digest print a warning. RPM and dpkg installs of converted packages pass `--nosignature` because Omni does not sign generated packages.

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

## Safety notes

- After an install, Omni scans ELF files for missing shared libraries and can repair them. Soft launching installed binaries (running them with `--version`) is off by default. Set `OMNI_ALLOW_SOFT_LAUNCH=1` to enable it, or `OMNI_SKIP_LAUNCH_CHECK=1` to skip the check.
- Root actions run through `sudo` use the `omni` package path. Omni refuses this when the path is not owned by root or is writable by the group or others. For root installs on a real system, install `omni` system-wide (for example with `pipx install .` as root or a system package) instead of running it from a user-owned checkout.
- Package database writes take a file lock. If another `omni` process holds the lock, Omni waits 60 seconds by default, then stops with an error. Set `OMNI_DB_LOCK_TIMEOUT` to change the wait in seconds.
- `omni remove` asks before deleting root-owned tracked files with `sudo`. In a non-interactive shell it refuses unless you add `--yes`. Recorded paths outside the install prefix are never deleted. Tracking records never trigger recursive directory deletion, and the prefix root is never deleted. The install manifest uses a lock, and a recorded build directory is deleted only when it is inside `~/.cache/omnipkg/builds`. Source-build project names are sanitized, and dry-run plans do not delete cached builds. On a Btrfs root, `omni update` saves a read-only snapshot in `/.snapshots/omni-update-*` before updating. It holds at most 10 update snapshots: when the count reaches 10, it removes the oldest 5 and keeps the 5 newest. Installing a local `.omni` package now converts missing dependencies from other distro repos when possible. Debian virtual D-Bus names such as `default-dbus-session-bus` resolve to the installed `dbus` package.

## Project layout

```text
omni/                 # Python package (CLI, detection, repology client, translation, native format)
omni/data/            # Bundled mapping data (included in wheels/sdists)
scripts/omni          # Source-checkout wrapper script
omni/data/completions/  # bundled fish/bash completions
tests/                # Unit tests
.github/workflows/    # CI
```

## Limitations (MVP)

- Package name translation is not always 1:1 (binary vs source packages, split packages, different naming conventions).
- Repology provides cross-distro index data, but not every package/repo is perfectly represented.
- Installing packages still depends on the native package manager and your system's configured repos.
- `omni convert` handles Debian/RPM → Arch conversion (metadata, mapped dependencies/provides including soname libraries e.g. `libgit2-1.9` → `libgit2` and ELF sonames like `libncurses.so.6` → `ncurses`, usrmerge, gzipped `.MTREE`, simple maintainer scripts/scriptlets) and unit tests cover fixture packages; a real-package check (`scripts/real_conversions.py`, run in CI when pacman/dpkg/rpm/xbps tools are present) converts real Debian/Fedora/Void/Arch packages and validates the output with those tools. Earlier manual checks on the maintainer's Arch host covered a Debian data package (`fortunes-debian-hints`), a tiny gcc-compiled binary, Debian’s `bat` binary, and Fedora’s `hello` RPM. It also handles the reverse **Arch → Debian** conversion (`.PKGINFO` → Debian control with parenthesised version constraints, mapped dependencies, `Installed-Size`/`md5sums`, `ar` archive; CI checks with real `dpkg-deb`) and **Arch → RPM** conversion (hand-built RPM header with immutable trailers, aligned store, SHA1/SHA256/MD5 signature digests and full file-list tags, gzip cpio payload; CI checks with real `rpm`). Simple Arch `.INSTALL` functions are translated to Debian maintainer scripts, RPM scriptlets, and xbps scripts in reverse conversions, with Arch soname dependencies (e.g. `libcrypto.so=4-64`, plus common desktop/graphics sonames such as cairo, pango, harfbuzz, X11, Wayland, and audio/image libraries) mapped to their provider package without the Arch-only version pin and unresolved soname entries dropped, Arch soname provides dropped and versioned Debian provides written as `name (= version)`, epochs preserved across Debian/RPM/Arch conversions (Arch epochs in Debian `Version`/dependency/provides fields and RPM epoch tags; Debian/RPM epochs in converted Arch packages and dependency constraints), with common `$1` patterns transformed (test-to-true/false, literal new version, and shell pattern-strip expansions like `${1%%[!0-9]*}` evaluated); upgrade bodies that need the old version handle Debian's `$2` directly (Arch's `vercmp` gets a small `dpkg --compare-versions` helper, and scripts with bash-only syntax use `#!/bin/bash`), while RPM/xbps old-version still need a guard and are skipped with a warning; xbps bodies that use bash-only syntax (directly or through a helper) are also skipped because xbps runs scripts with `/bin/sh`; helper shell functions defined outside `pre_*`/`post_*` (e.g. `post_common`) are copied into each generated script it calls, so calls resolve without carrying unused helpers (e.g. bash-only helpers in `/bin/sh` xbps scripts); dynamic helper calls keep all helpers, heredoc bodies keep their original indentation in generated scripts, and translated bodies run inside small shell functions so `local` variables and `return` work as they do in Arch functions. systemd enable/restart/stop actions (`systemctl` and `deb-systemd-*` calls) in Debian postinst/prerm are ported to Arch `systemctl` calls (`--user` units become `systemctl --global enable`; other commands in mixed scripts are dropped, stated in the generated script). Literal-path `ucf` installs/purges (including simple `for` loops over word lists, install mode) are ported to install-if-absent copies/removals. Debian `adduser`/`addgroup`/`useradd` creations are ported to guarded Arch `useradd`/`groupadd` equivalents (following `chown`/`mkdir`/`chmod` lines pass through). Complex scripts (debconf logic beyond template installs and generated-config ports, `ucf` calls with unresolved variables, remaining `$1`-conditional logic, and other package-specific delegation) are skipped with a warning and need a manual port; debconf template installs (mktemp copy + `ucf`) are ported as install-if-absent template defaults with env-overridable debconf answers (`OMNI_DEBCONF_*`), and heredoc/echo-generated config files are ported with debconf answers substituted the same way — including runtime-composed dynamic questions (e.g. `tzdata/Zones/$AREA`, resolved in generated scripts — template installs and generated configs alike — via indirect env expansion), multi-answer assemblies, literal pre-`db_get` assignments as fallback defaults, and temp-symlink rename patterns (`ln -nsf ... && mv -f ...`) plus standalone `ln -s` creations, ported as install-if-absent blocks/lines; PostgreSQL cluster init/upgrade (`pg_upgrade`) and MariaDB data-directory init/upgrade (`mariadb-upgrade`) are ported to generated Arch scripts, as are Debian `locales` generation (`locale.gen`/`locale-gen` from `OMNI_DEBCONF_LOCALES_*` or `$LANG`), sudo's locked-root removal guard (remove-only, bypassable with `SUDO_FORCE_REMOVE=yes`), systemd's active-init removal guard in prerm (remove-only), `dpkg-maintscript-helper mv_conffile` moves in preinst (guarded; `rm_conffile` dropped), and postrm/prerm `systemctl daemon-reload`-only and bare `invoke-rc.d <name> stop` actions (purge cleanups such as `rm -rf` of data dirs and `dpkg-statoverride` are deliberately not ported to Arch removal, and purge-only `deb-systemd-helper`/`update-rc.d` cleanup blocks are treated as trivial); Debian apache2 defaults enabling (fresh-install guarded via payload `a2enmod`/`a2enconf`/`a2ensite` with symlink fallback) and postfix configuration (`main.cf`/`master.cf` creation from templates, guarded `postconf` defaults, `OMNI_DEBCONF_POSTFIX_*` overrides, aliases/`newaliases`, postfix/postdrop users), ssl-cert snakeoil creation, exim4 configuration (`update-exim4.conf.conf` generation from `OMNI_DEBCONF_EXIM4_*` overrides, aliases, `update-exim4.conf` regeneration), and dovecot private-dir/snakeoil symlinks are ported to generated Arch scripts (with generated `.INSTALL` heredoc bodies emitted verbatim so terminators stay valid), as are fail2ban log-file touch/chown/chmod passthrough lines and ufw configuration (template rule files install-if-absent, `ENABLED=` from `OMNI_DEBCONF_UFW_ENABLE`, allow-known/custom-port rules, app-profile update), cryptsetup `crypttab` creation, cryptdisks symlinks, and the active-mapping removal guard, and `systemd-tmpfiles --create <conf>` postinst snippets are ported to guarded `systemd-tmpfiles` calls; binaries may still fail if their libraries are incompatible (e.g. Fedora’s `sl` needs narrow `libncurses.so.6`, which Arch doesn’t ship) — conversions to Arch now warn when payload binaries need sonames missing from the host’s library directories. Source RPMs (`.src.rpm`) are rejected.
- Arch → RPM dependency mapping uses Fedora names for common desktop/graphics libraries (cairo, pango, harfbuzz, gdk-pixbuf2, librsvg, libnotify, libsecret, X11, Wayland, and audio/image libraries); Arch ↔ xbps mapping uses the matching Arch/Void names for plain dependencies and ELF sonames in both directions. The shared soname map also covers pangoft2/pangocairo, Wayland cursor/egl, GLib, GTK3/GTK4, libadwaita, cairo-gobject, PulseAudio, X11 extension (Xtst, Xcomposite, Xdamage, XScrnSaver), GStreamer, Vulkan loader, json-c, PAM, ALSA, libusb, libgudev, NSS/NSPR, libsoup3, ACL/attr, audit, libcap-ng, libyaml, GnuTLS, libtasn1, libidn2, libnghttp2, libssh2, krb5, libldap, p11-kit, Nettle, GMP, libunistring, libpsl, libsasl2, libverto, keyutils, e2fsprogs (libcom_err/libss/libe2p/libext2fs), liblmdb, libarchive, libpcap, libevent (including the core/extra/pthreads/openssl libraries), libuv, and libseccomp sonames (Debian splits for `libatopology2`, `libauparse0`, `libgnutls-openssl27`, `libgnutlsxx30`, krb5 packages, `libhogweed6`, `libgmpxx4ldbl`, `libkeyutils1`, `libcom-err2`, `libss2`, `libext2fs2`, `liblmdb0`, and the libevent split packages; Fedora maps `libgnutlsxx` to `gnutls-c++`, `libgmpxx` to `gmp-c++`, `libkeyutils` to `keyutils-libs`, `libcom_err`/`libss` to their packages, e2fs libraries to `e2fsprogs-libs`, and `liblmdb` to `lmdb-libs`; Void splits `libkeyutils`, `gmpxx`, and `e2fsprogs-libs`).
- Converted `mdadm`/`lvm2`/`cryptsetup` packages do not configure the Arch initramfs: Debian's `update-initramfs` hooks have no direct mkinitcpio equivalent, so add the relevant mkinitcpio hooks (`mdadm_udev`, `lvm2`, `encrypt`/`sd-encrypt`) manually if you boot from assembled volumes.
- Arch package fetch by name searches the CachyOS repos first on `x86_64` (`cachyos`, `cachyos-v3`/`cachyos-core-v3`/`cachyos-extra-v3`, and `cachyos-v4`/`cachyos-core-v4`/`cachyos-extra-v4`), then official `extra`/`core`; CachyOS repos are read as zstd repo databases from `mirror.cachyos.org`.
- Void `.xbps` conversion works both ways (xbps → Arch and Arch → xbps, including fetch-by-name from Void's repo index), covered by fixture tests and the real-package CI check; an earlier manual run used real Void/Arch `sl` packages and an `xbps-install` install/run/erase cycle. Arch → xbps conversion generates `shlib-requires` from ELF `DT_NEEDED` entries and pulls the providing packages into `run_depends`; `omni update` tracks upstream versions for Deb/RPM/xbps-converted installs.
- Debian infrastructure dependencies with no Arch equivalent (`debconf*`, `ucf`, …) are omitted with an explicit unmapped-dependency note. Script-heavy packages may still need manual ports (e.g. `ca-certificates` now gets a generated trust-bundle script for its `update-ca-certificates` postinst/postrm calls, checked in the maintainer's manual run to rebuild the bundle with 148 certs; Debian `update-alternatives` install/remove calls are ported to direct symlink creation/cleanup; PostgreSQL cluster creation (`configure_version`) and MariaDB data-directory initialization (`mariadb-install-db`) are ported to generated Arch init scripts).
- Source builds are best-effort and depend on the upstream build system and dependencies being discoverable.

Development: run `python3 scripts/stress_coverage.py [packages…]` to measure maintainer-script translation coverage across popular Debian packages, or `python3 scripts/stress_coverage.py --reverse` to measure Arch `.INSTALL` translation to Debian/RPM/xbps (cached downloads under `/tmp/omni-coverage`). Both modes also syntax-check each generated script with `bash -n`/`sh -n`, check declared `/bin/sh` scripts for bash-only syntax, and report failures.

## License

MIT. See `LICENSE`.
