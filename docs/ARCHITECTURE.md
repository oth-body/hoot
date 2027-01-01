# hoot — architecture

`hoot` is a Nostr client for the terminal, written in [Blood](https://blood-lang.org).

One Blood package (`hoot`), one binary (`hoot.main`), and one namespace per Nostr concern
under `src/`. Every namespace owns its files; nothing else may edit them.

```
main.blood                 entry point: wires services, dispatches CLI or TUI
src/event/                 hoot.event      NIP-01 event model, canonical id
src/secp256k1/             hoot.secp256k1  pure-Blood field/group math, BIP-340, ECDH
src/sign/                  hoot.sign       event signing and verification
src/nip19/                 hoot.nip19      bech32/bech32m + NIP-19 entities
src/nip44/                 hoot.nip44      NIP-44 v2 payloads and conversation keys
src/relay/                 hoot.relay      WebSocket client, NIP-01 messages, relay pool
src/store/                 hoot.store      config dir, relays.txt, profiles, encrypted keys
src/nip17/                 hoot.nip17      gift-wrapped private DMs
src/nwc/                   hoot.nwc        NIP-47 wallet connect, NIP-57 zaps, LNURL
src/nip89/                 hoot.nip89      app handler announcements
src/qr/                    hoot.qr         QR encoder (ready for NIP-46 pairing)
src/cli/                   hoot.cli        flag parsing
src/prompt/                hoot.prompt     terminal prompts, hidden password input
src/commands/              hoot.commands   the one-shot command dispatcher
src/tui/                   hoot.tui        full-screen app on `pkg/tui`
```

## Rules

- **Pure Blood crypto.** `secp256k1` is implemented in Blood on `std.bigint`; no FFI, no
  shelling out. Test against published vectors (BIP-340, NIP-44, NIP-19).
- **Every module ships tests** in a sibling `*_tests.blood` file. `blood test` must pass.
- **Errors** are module enums implementing `std.Show`, surfaced with `fails { ... }`.
- **No `unsafe`, no C sources.** `package.blood` keeps `ffi: Ffi {}` only because `pkg/tui`
  needs it to talk to the terminal.
- TLS and the crypto backends are Blood's pure implementations (`tls.Unaudited`,
  `std.crypto`). They are pre-alpha and unaudited; say so wherever a user might read it.

## Module contracts

These signatures are the integration surface. Implement them exactly; add helpers freely.

### `hoot.event` (implemented)

```blood
pub struct Event { pub id: str, pub pubkey: str, pub created_at: u64, pub kind: u64,
                   pub tags: Vec<Vec<str>>, pub content: str, pub sig: str }
pub fn canonical(ev: Event) -> str
pub fn compute_id(ev: Event) -> str
pub fn with_id(move ev: Event) -> Event
pub fn id_matches(ev: Event) -> bool
pub fn tag_value(ev: Event, name: str) -> Option<str>
pub fn tag_values(ev: Event, name: str) -> Vec<str>
pub fn hashtag_tags(content: str) -> Vec<Vec<str>>
```

### `hoot.secp256k1`

Keys, messages and signatures are raw bytes; hex conversion belongs to callers.

```blood
pub enum SecpError { BadSecretKey, BadPublicKey, BadSignature, BadMessage }

pub fn seckey_is_valid(sk: [u8]) -> bool
pub fn pubkey_is_valid(pk: [u8]) -> bool
pub fn pubkey_from_seckey(sk: [u8]) -> [u8; 32] fails { SecpError }      // x-only (BIP-340)
pub fn schnorr_sign(sk: [u8], msg: [u8], aux: [u8]) -> [u8; 64] fails { SecpError }
pub fn schnorr_verify(pk: [u8], msg: [u8], sig: [u8]) -> bool
pub fn ecdh_x(sk: [u8], peer_pk: [u8]) -> [u8; 32] fails { SecpError }  // x of shared point
```

### `hoot.nip19`

```blood
pub enum Nip19Error { BadChecksum, BadPrefix, BadLength, BadTlv }

pub fn bech32_encode(hrp: str, data: [u8], bech32m: bool) -> str
pub fn bech32_decode(s: str, bech32m: bool) -> (str, Vec<u8>) fails { Nip19Error }

pub fn npub_encode(pk_hex: str) -> str
pub fn npub_decode(s: str) -> str fails { Nip19Error }        // hex pubkey
pub fn nsec_encode(sk_hex: str) -> str
pub fn nsec_decode(s: str) -> str fails { Nip19Error }        // hex seckey
pub fn note_encode(id_hex: str) -> str
pub fn note_decode(s: str) -> str fails { Nip19Error }        // hex event id
pub fn nevent_encode(id_hex: str, relays: Vec<str>, author_hex: str) -> str
pub fn nevent_decode(s: str) -> (str, Vec<str>, str) fails { Nip19Error }
pub fn nprofile_encode(pk_hex: str, relays: Vec<str>) -> str
pub fn nprofile_decode(s: str) -> (str, Vec<str>) fails { Nip19Error }
pub fn naddr_encode(identifier: str, pubkey_hex: str, kind: u64, relays: Vec<str>) -> str
pub fn naddr_decode(s: str) -> (str, str, u64, Vec<str>) fails { Nip19Error }
```

### `hoot.nip44`

Legacy NIP-04 is not implemented: Blood's standard library exposes no AES block cipher.

```blood
pub enum Nip44Error { BadPayload, BadVersion, BadMac, BadPadding, TooLong, BadKey }
pub fn conversation_key(sk: [u8], peer_pk: [u8]) -> [u8; 32] fails { Nip44Error }
pub fn message_keys(conversation_key: [u8; 32], nonce: [u8; 32]) -> ([u8; 32], [u8; 12], [u8; 32]) fails { Nip44Error }
pub fn calc_padded_len(unpadded: u64) -> u64
pub fn random_nonce() -> [u8; 32] needs { std.sys.Random }
pub fn encrypt(conversation_key: [u8; 32], plaintext: str, nonce: [u8; 32]) -> str fails { Nip44Error }
pub fn decrypt(conversation_key: [u8; 32], payload: str) -> str fails { Nip44Error }
```

### `hoot.relay`

```blood
pub struct Filter { pub ids: Vec<str>, pub authors: Vec<str>, pub kinds: Vec<u64>,
                    pub e: Vec<str>, pub p: Vec<str>, pub t: Vec<str>,
                    pub since: Option<u64>, pub until: Option<u64>, pub limit: Option<u64>,
                    pub tag_filters: Vec<(str, Vec<str>)> }

pub enum Message { Event { sub_id: str, event: hoot.event.Event }, Eose { sub_id: str },
                   Ok { event_id: str, accepted: bool, message: str },
                   Notice { message: str }, Closed { sub_id: str, message: str },
                   Auth { challenge: str } }

pub fn parse_message(text: str) -> Message fails { RelayError }
pub fn message_json(...) -> str

pub struct Relay  // one live wss:// connection
pub fn connect(url: str) -> Relay fails { RelayError }
pub fn send(mut r: Relay, text: str) fails { RelayError }
pub fn next_message(mut r: Relay, timeout_ms: u64) -> Option<Message> fails { RelayError }
pub fn close(move r: Relay)

pub fn query(relays: Vec<str>, filters: Vec<Filter>, timeout_ms: u64) -> Vec<hoot.event.Event>
pub fn publish(relays: Vec<str>, event: hoot.event.Event, timeout_ms: u64) -> Vec<(str, bool, str)>
```

### `hoot.store`

```blood
pub fn config_dir() -> str
pub fn relay_list() -> Vec<str>                       // relays.txt, else defaults
pub fn save_relays(relays: Vec<str>) fails { std.sys.IoError }
pub struct Profile { pub id: str, pub name: str, pub pubkey: str, pub created_at: u64 }
pub fn list_profiles() -> Vec<Profile>
pub fn default_profile() -> Option<Profile>
pub fn add_profile(name: str, nsec_or_hex: str, password: str) -> Profile fails { StoreError }
pub fn unlock(profile_id: str, password: str) -> [u8; 32] fails { StoreError }   // seckey bytes
pub fn delete_profile(profile_id: str) fails { StoreError }
pub fn save_nwc(uri: str) fails { StoreError }
pub fn load_nwc() -> str fails { StoreError }
```

### `hoot.sign`

```blood
pub enum SignError { BadKey, Failed }
pub fn pubkey_hex(sk: [u8]) -> str fails { SignError }
pub fn sign(move ev: hoot.event.Event, sk: [u8]) -> hoot.event.Event fails { SignError }
pub fn verify(ev: hoot.event.Event) -> bool
```

### `hoot.nip17`

```blood
pub struct DirectMessage { pub id: str, pub sender: str, pub created_at: u64, pub content: str, pub wrap_id: str }
pub fn random_key() -> [u8; 32] needs { std.sys.Random }
pub fn rumor(sender_hex: str, recipient_hex: str, text: str, created_at: u64) -> hoot.event.Event
pub fn wrap(sk: [u8], recipient_hex: str, text: str, created_at: u64,
            ephemeral_sk: [u8; 32], wrap_created_at: u64) -> hoot.event.Event fails { DmError }
pub fn unwrap(sk: [u8], wrap_ev: hoot.event.Event) -> Option<DirectMessage>
pub fn inbox_filter(my_pubkey_hex: str, limit: u64) -> hoot.relay.Filter
```

### `hoot.nwc`

```blood
pub struct Connection { pub wallet_pubkey: str, pub relay: str, pub secret: [u8; 32] }
pub struct PayEndpoint { pub callback: str, pub min_sendable: u64, pub max_sendable: u64,
                         pub allows_nostr: bool, pub nostr_pubkey: str }
pub struct Payment { pub invoice: str, pub preimage: str, pub zapped: bool }

pub fn parse_uri(uri: str) -> Connection fails { WalletError }
pub fn request_event(conn: Connection, method: str, params_json: str, created_at: u64) -> hoot.event.Event fails { WalletError }
pub fn pay_invoice(conn: Connection, invoice: str, timeout_ms: u64, created_at: u64) -> str fails { WalletError }
pub fn lnurl_pay_url(lud16: str) -> str
pub fn fetch_pay_endpoint(url: str) -> PayEndpoint fails { WalletError }
pub fn fetch_invoice(endpoint: PayEndpoint, amount_msats: u64, zap_request_json: str) -> str fails { WalletError }
pub fn invoice_amount_msats(invoice: str) -> Option<u64>
pub fn zap_request_event(recipient_pubkey: str, event_id: str, amount_msats: u64, comment: str,
                         relays: Vec<str>, created_at: u64) -> hoot.event.Event
pub fn lightning_address(pubkey: str, relays: Vec<str>) -> str
pub fn tip(conn: Connection, lud16: str, amount_sats: u64, created_at: u64, timeout_ms: u64) -> Payment fails { WalletError }
pub fn zap(conn: Connection, sk: [u8], recipient_pubkey: str, event_id: str, amount_sats: u64,
           comment: str, relays: Vec<str>, created_at: u64, timeout_ms: u64) -> Payment fails { WalletError }
```

### `hoot.nip89`

```blood
pub struct Handler { pub pubkey: str, pub supported_kinds: Vec<u64>, pub platforms: Vec<(str, str)> }
pub fn handler_event(kinds: Vec<u64>, platforms: Vec<(str, str)>, created_at: u64) -> hoot.event.Event
pub fn recommendation_event(handler_pubkey: str, d_identifier: str, kind: u64, relay_hint: str,
                            platform: str, created_at: u64) -> hoot.event.Event
pub fn handler_filter(kind: u64) -> hoot.relay.Filter
pub fn parse_handlers(events: Vec<hoot.event.Event>) -> Vec<Handler>
```

### `hoot.qr`

```blood
pub struct Matrix { pub size: u64, pub modules: Vec<bool> }
pub fn encode(text: str) -> Matrix fails { QrError }
pub fn render_lines(m: Matrix, quiet_zone: u64) -> Vec<str>
```

### `hoot.cli`, `hoot.prompt`, `hoot.commands`, `hoot.tui`

`hoot.cli.parse` turns the argument vector (program name first) into `Args`; `hoot.prompt` reads
the password without echoing it; `hoot.commands.run` dispatches one command; `hoot.tui.run` starts
the full-screen app when no flags are given. Their public surfaces are the functions the
dispatcher and the app call.
