# VSRig

Linux installer and manager for **Vintage Story** desktop clients (`x86_64`)
and headless servers (`x86_64`, `aarch64`), with optional `net` and `bin`
extensions and a terminal UI.

- **Version:** `0.1.0-alpha.1+20260931`
- **Requirements:** Linux, `/bin/sh`, Python `3.11+`

## Quick Start

```bash
git clone [https://github.com/sandeepansg/vsrig.git](https://github.com/sandeepansg/vsrig.git) ~/vsrig
mkdir -p ~/.local/bin
ln -sf ~/vsrig/bin/vsrig ~/.local/bin/vsrig

vsrig -V
vsrig status
```

Run `vsrig` with no arguments on a terminal to open the interactive UI, or set
CLI as default:

```bash
vsrig config set ui.default_mode cli
```

## Features

- **Client & Server:** Install, update, switch, repair, and clean Vintage Story
  builds with matching `.NET` runtimes, resumable downloads, and `systemd --user`
  server units.
- **Harmony (`vsrig harmony`):** Inspect local vs. remote `Lib/0Harmony.dll`
  versions, sync compatible `2.x` releases (`fat`/`thin`), or restore stock.
- **Network (`vsrig net`):** Manage ZeroTier (`status`, `up`, `down`) and port
  `42420` TCP/UDP firewall rules.
- **Binary (`vsrig bin`):** Compress, optionally encrypt (passphrase + key
  file), pack (`bin`/`png`/`txt`/`raw`), verify, and apply custom executables.

See [docs/GUIDE.md](docs/GUIDE.md) for commands and examples.

## Verify

```bash
sh tools/governor.sh
```

## License

Code: `MIT` (`LICENSES/MIT.txt`). Documentation: `CC0-1.0` (`LICENSES/CC0-1.0.txt`).

<!-- File-Version: 0.1.0-alpha.4+20261211 -->
