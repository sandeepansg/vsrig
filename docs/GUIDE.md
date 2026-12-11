# VSRig Guide

Command reference and workflows for `vsrig` (`0.1.0-alpha.1+20260931`).

## Setup

```bash
vsrig -V
vsrig status
vsrig -r server status
```

All user configs, caches, installs, and reports are stored under standard XDG
directories outside the repository.

## Client & Server

```bash
# Desktop client
vsrig sync
vsrig launch

# Headless server
vsrig -r server sync
vsrig -r server unit
vsrig -r server start
```

## Maintenance & Harmony

```bash
vsrig repair --offline
vsrig clean -n --cache --proofs

vsrig harmony status
vsrig harmony sync --flavor fat --policy minor-latest
vsrig harmony restore
```

## Extensions

### Network (`vsrig net`)

Reads native ZeroTier state from `/var/lib/zerotier-one/networks.d/` and opens
separate TCP and UDP port `42420` rules on `zt+`.

```bash
vsrig net status --reveal
vsrig net up <16HEX_NETWORK_ID>
vsrig net down <16HEX_NETWORK_ID>
```

### Binary (`vsrig bin`)

Packs raw or encoded executables into self-describing `.vsb` (`bin`), 16px PNG
(`png`), Base85 text (`txt`), or `raw` files with optional passphrase encryption
(yielding a mode-`0600` key file). Supports local paths, URLs, `gist:<id>[/<file>]`,
and `git:<repo>#<file>[@<ref>]`.

```bash
vsrig bin pack --encrypt --bench -- /path/to/binary
vsrig bin verify
vsrig bin apply -n
```

## Commands

| Group | Command | Purpose |
| :--- | :--- | :--- |
| **Status** | `vsrig status [-j]` / `vsrig list [-j]` / `vsrig proof [-j]` | Check host, list versions, view report |
| **Lifecycle** | `vsrig sync` / `vsrig repair` / `vsrig clean` | Install, update, reinstall, or clean |
| **Versions** | `vsrig use <ver>` / `vsrig remove --confirm <ver>` | Switch or remove installed versions |
| **Run** | `vsrig launch` / `vsrig -r server <start\|stop\|restart\|console\|unit>` | Run client or manage server |
| **Harmony** | `vsrig harmony <status\|sync\|restore>` | Manage `Lib/0Harmony.dll` |
| **Config** | `vsrig config <ls\|get\|set\|unset\|check>` | Inspect and edit `config.toml` |
| **Extensions** | `vsrig net <status\|up\|down\|proof>` / `vsrig bin <cmd>` | Networking and binary packaging |

Exit codes: `0` ok, `1` error, `2` usage error. Options precede operands.

<!-- File-Version: 0.1.0-alpha.5+20261211 -->
