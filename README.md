# hoot — a Nostr client for your terminal, in Blood

Read and post on Nostr from a full-screen TUI or the command line, send private DMs, and tip or
zap in sats. This is a from-scratch rewrite of hoot in [Blood](https://blood-lang.org); the Go
implementation stays on `master`.

> Blood is early pre-alpha and its TLS and crypto stacks are unaudited. hoot signs with your Nostr
> key and can spend sats through a connected wallet — treat it as a hobby project, not something
> to trust with money.

## Features

- **Full-screen TUI** (`hoot` with no flags): home, global and following feed, direct messages,
  composing notes, relay list.
- **Command line** for scripts: post, list your notes, read your profile, change single profile
  fields, read replies, send and read private DMs.
- **Private DMs (NIP-17)**: gift-wrapped messages, read and sent.
- **Tips and zaps**: any Nostr Wallet Connect wallet (NIP-47), NIP-57 zaps when the recipient
  supports them, and a plain tip otherwise. hoot refuses invoices for the wrong amount.
- **NIP-89** app-handler commands.
- **Pure Blood crypto**: secp256k1 with BIP-340 Schnorr signing and verification, ECDH, NIP-44 v2,
  bech32 (NIP-19), all implemented in this repository and tested against published vectors.

Not implemented yet: signing in with Amber (NIP-46 remote signer — `src/qr` is ready for it),
reading legacy NIP-04 DMs (Blood's standard library has no AES block cipher), replies, likes and
zaps from inside the TUI, and switching between several profiles in the TUI. Screens load from
relays synchronously, so the UI pauses while a feed or inbox is fetched.

## Build

Needs the Blood toolchain (0.0.30) and Clang 16+.

```bash
blood pkg lock        # once, after cloning
blood check
blood test
blood build -o hoot
```

## Usage

### TUI

Run `hoot` with no arguments. Keys: **↑/↓** or **j/k** move, **Esc** goes back, **Ctrl+C** quits.
On the home screen: `p` post, `f` feed, `d` direct messages, `r` relays, `q` quit. In the feed, `g`
switches between the global and the following feed and `r` reloads. On the compose screen
**Ctrl+D** publishes.

### CLI

The CLI uses the profile stored with `hoot -s -k <nsec>`. It prompts for the password, or reads
it from `HOOT_PASSWORD`.

| Flag | Description |
| --- | --- |
| `-m "text"` | Post a note (`#hashtags` become `t` tags) |
| `-r "url1,url2"` | Relays to use instead of your saved list |
| `-l` | Show your last 4 notes |
| `-p` | Show your profile (kind 0) JSON |
| `-set key=value` | Change one profile field and keep the rest (repeatable; empty value removes it) |
| `-u '<json>'` | Publish a whole new profile. **Replaces everything**, so prefer `-set` |
| `-dms` | Show your private messages (NIP-17) |
| `-dm <npub> -m "text"` | Send a private DM (NIP-17) |
| `-replies <id>` | Show replies and reactions to a note (`note1…`, `nevent1…` or hex) |
| `-s -k <nsec>` | Store a private key, encrypted with a password |
| `-nwc "uri"` | Save your Nostr Wallet Connect connection string |
| `-tip <sats> -user <who>` | Tip a Lightning address, npub or hex pubkey |
| `-zap <sats> -user <npub\|hex>` | Send a signed NIP-57 zap (optional `-event <id>` and `-comment "text"`) |
| `-register-handler "kinds"` | NIP-89: announce a handler app (with `-url-template`, `-platform`) |
| `-recommend "pk:d:kind"` | NIP-89: recommend a handler app |
| `-find-handlers <kind>` | NIP-89: list handler apps for a kind |
| `-npub` | Print your npub |
| `-version` | Print the version |
| `-h` | Print the flag list |

### Configuration

`$HOOT_CONFIG_DIR`, else `$XDG_CONFIG_HOME/hoot`, else `~/.config/hoot` holds `profiles.json`
(keys encrypted with scrypt and AES-256-GCM), `relays.txt` and `nwc.txt`. Without a `relays.txt`,
hoot uses `wss://relay.damus.io`, `wss://nos.lol` and `wss://relay.primal.net`.

## Layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module map and the contracts each
namespace implements.

## License

MIT — see [LICENSE](LICENSE).
