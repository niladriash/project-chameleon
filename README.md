<p align="center">
  <img src="./public/assets/img/Chameleon-logos.webp" alt="Project Chameleon logo" width="120">
</p>

<h1 align="center">Project Chameleon</h1>

<p align="center">
  Client-side MP3 audio steganography with optional <strong>PBKDF2-SHA256 + AES-256-GCM</strong> encryption.<br>
  Zero servers. Zero uploads. Zero external JavaScript dependencies.
</p>

<p align="center">
  <a href="https://niladriash.github.io/project-chameleon/"><strong>Live Demo →</strong></a> ·
  <a href="https://niladriash.github.io/project-chameleon/guide/"><strong>Technical Guide</strong></a>
</p>

<p align="center">
  <img alt="Zero Dependencies" src="https://img.shields.io/badge/dependencies-0-2ecc71">
  <img alt="Web Crypto AES-256-GCM" src="https://img.shields.io/badge/crypto-AES--256--GCM-3498db">
  <img alt="Offline PWA" src="https://img.shields.io/badge/PWA-offline--first-138673">
  <img alt="Tests Passing" src="https://img.shields.io/badge/tests-23%20passing-2ecc71">
  <img alt="MIT License" src="https://img.shields.io/badge/license-MIT-f39367">
</p>

---

## Features

- **100% Browser-Local** — files never leave your device (`Web Crypto API`, `FileReader`, `TextEncoder`/`TextDecoder`).
- **Authenticated Encryption** — optional password (min 8 chars) uses `PBKDF2-HMAC-SHA256` (210,000 iterations, random 16 B salt) + `AES-256-GCM` (random 12 B IV, 128-bit auth tag). Wrong passwords fail cleanly.
- **Two Payload Types** — hide plain UTF-8 **text messages** or arbitrary small **binary files** (with filename & MIME header).
- **Compression Before Encrypt** — native `CompressionStream('deflate-raw')` runs automatically before encryption when smaller (~2–3× capacity for text).
- **Audio A/B Preview** — built-in `<audio controls>` lets you compare Original vs. Encoded (`-stego.mp3`) playback before downloading.
- **Offline-First PWA** — `manifest.json` + `sw.js` service worker pre-cache the entire app shell for offline use.
- **Three Storage Modes**:
  - **Stealth** (`1 bit/frame`): uses only the MPEG private bit — zero changes to emphasis, copyright, or original header flags.
  - **Standard** (`5 bits/frame`): higher frame-header capacity.
  - **High-Capacity (`ID3v2 PRIV`)**: stores up to 20 MB inside a standard ID3v2.3/v2.4 `PRIV` frame (`owner: "chameleon\0"`) while preserving existing metadata and leaving all audio frames untouched.
- **Keyed Frame Scattering** — optional password-derived (`SHA-256` + Fisher–Yates) payload frame permutation kills sequential frame signatures.
- **Integrity & False-Positive Protection** — 13-byte `'CHM1'` header (`2⁻³²` false-positive rate) + IEEE `CRC-32` verification.
- **Hardened MP3 Parser** — supports MPEG-1, MPEG-2, and MPEG-2.5 Layer III; safely skips stacked ID3v2/v2.4 footer and ID3v1 tags; single-pass offset indexing eliminates infinite loops.
- **Lightweight & Accessible** — ~39 KB total custom JS + ~7 KB CSS, strict CSP, keyboard-accessible drag-and-drop, `aria-live` status updates, and `prefers-reduced-motion` support.

## Storage Mode Comparison

| Algorithm / Mode | Where Data Lives | Capacity (3-min 128 kbps MP3) | Modifies Audio Header Metadata? | Keyed Scattering? | Visible to Tag Viewers? |
| --- | --- | --- | --- | --- | --- |
| **Stealth** | MPEG private bit (`1 bit/frame`) | ~850 B raw (~2 KB compressed) | No | Optional | No |
| **Standard** | Header bits (`5 bits/frame`) | ~4.2 KB raw (~10 KB compressed) | Yes (copyright/original/emphasis) | Optional | No |
| **Inter-Frame Padding** | Sync-safe chunks between MP3 frames | ~4 MB (up to 5 MB cap) | No (0 header/tag edits) | N/A | No |
| **EOF Append** | Trailer after last frame (pre-ID3v1) | Up to **20 MB** | No (0 audio/tag edits) | N/A | No |
| **ID3v2 `PRIV`** | `ID3v2.3/v2.4 PRIV` frame | Up to **20 MB** | No (0 audio frames touched) | N/A | Yes (use password) |

## Flow Diagrams

| Embed & Encrypt | Extract & Decrypt |
| :---: | :---: |
| <img src="./public/assets/img/image4.webp" alt="Embedding flowchart" width="320"> | <img src="./public/assets/img/image5.webp" alt="Extraction flowchart" width="320"> |

## Architecture

```mermaid
flowchart LR
    A["MP3 File (Drop / Select)"] --> B["MP3Parser<br/>(js/mp3-parser.js)"]
    B --> C{"'CHM1' header<br/>in frames 0..103?"}
    C -- "No (Embed)" --> D["UTF-8 Message"]
    D --> E{"Password set?"}
    E -- "Yes" --> F["ChameleonCrypto<br/>PBKDF2 + AES-256-GCM"]
    E -- "No" --> G["MP3Stego.embed()<br/>CRC-32 + 1 or 5 bits/frame"]
    F --> G
    G --> H["Download *-stego.mp3"]
    C -- "Yes (Extract)" --> I["MP3Stego.extract()<br/>Verify CRC-32"]
    I --> J{"Encrypted flag?"}
    J -- "Yes" --> K["ChameleonCrypto.decrypt()"]
    J -- "No" --> L["Display & Copy Text"]
    K --> L
```

## Project Layout

```text
├── .github/workflows/       # CI & automated GitHub Pages deployment
├── .gitignore
├── LICENSE                  # MIT License
├── package.json             # Zero-dependency scripts (test, check, serve)
├── README.md
├── SECURITY.md              # Threat model & cryptographic design
├── public/                  # Deployable web app (served directly by Pages)
│   ├── .nojekyll
│   ├── 404.html
│   ├── index.html           # Landing page & studio (clean URL: /)
│   ├── manifest.json        # Web app manifest (PWA)
│   ├── sw.js                # Service worker (network-first HTML, cache-first assets)
│   ├── guide/
│   │   └── index.html       # Technical guide & flow diagrams (clean URL: /guide/)
│   └── assets/
│       ├── css/style.css    # Dependency-free responsive dark theme
│       ├── img/             # WebP diagrams & logo, SVG icon, favicon
│       └── js/              # crypto, codec, mp3-parser, mp3-stego, ui, app
└── tests/
    ├── test-core.js         # Parser, stego, crypto & E2E tests
    ├── test-ui.js           # UTF-8 truncation & formatting tests
    └── test-features.js     # Compression, file envelope, scattering & ID3v2 PRIV tests
```

## Binary Format

Frames `0..103` store a 13-byte header in the **MPEG private bit only** (1 bit/frame):

| Offset | Size | Field |
| --- | --- | --- |
| `0` | 4 B | Magic bytes `'CHM1'` (`0x43 0x48 0x4D 0x31`) |
| `4` | 1 B | Flags (`0x01` encrypted, `0x02` deflated, `0x04` stealth, `0x08` file envelope, `0x10` scattered) |
| `5` | 4 B | Payload length (`uint32` big-endian) |
| `9` | 4 B | IEEE `CRC-32` checksum of payload bytes |

Payload frames start at frame `104` (1 or 5 bits/frame depending on mode).

## Run Locally & Test

```sh
# Serve locally (required for Web Crypto API on localhost)
npm run serve

# Syntax check + run all unit tests (Node.js 18+)
npm run check
npm test
```

## CLI Usage

Project Chameleon ships a zero-dependency CLI (`cli.js`) that reuses the same `public/assets/js/*` engine as the web app.

### Install / Run Options

```sh
# 1. Run directly (Node.js >=18)
node cli.js --help

# 2. Global install on PATH (<50 KB, requires Node.js >=18)
npm link        # or: npm i -g .
chameleon --help

# 3. Standalone single binary (no Node required)
# Download from GitHub Releases (win-x64, linux-x64, macos-arm64), or build locally (Node 26+):
npm run build:sea
```

### Commands

```sh
# Inspect MP3 metadata, capacities, SHA-256, and any embedded CHM1 payload
chameleon info track.mp3

# Embed an encrypted, scattered text message (mode: stealth|standard|inter-frame|eof-append|id3-priv)
chameleon embed track.mp3 -m "secret note" --mode standard --scatter -p "strong-password"

# Embed a binary file using EOF Append (password via env avoids shell history)
CHAMELEON_PASSWORD="strong-password" chameleon embed track.mp3 -f secret.pdf --mode eof-append -o out.mp3

# Extract text to stdout (or pass -o <path> for file/text output; --force allows overwrite)
chameleon extract track-stego.mp3 -p "strong-password"
```

## Security

See [SECURITY.md](./SECURITY.md) for the cryptographic specification, threat model, and steganography limitations (including re-encoding/transcoding caveats).

## License

Released under the [MIT License](./LICENSE).

## How AI Was Used in This Project

Project Chameleon itself contains **no AI or ML at runtime** — it runs purely on deterministic browser/Node APIs (`Web Crypto`, `CompressionStream`, binary MP3 parsing).

AI coding assistants were used during development under human direction and review for:
- **Architecture & refactoring** — hardening the MP3 parser, adding storage modes (`ID3v2 PRIV`, `EOF Append`, `Inter-Frame Padding`), splitting `mp3-stego.js` into focused modules (`stego-header.js`, `stego-backends.js`, `mp3-stego.js`), and keeping the codebase zero-dependency under strict CSP.
- **UI & tooling** — implementing the sample MP3 generator, byte diff / SHA-256 inspector, 1-click capacity auto-switch, standalone `cli.js`, and the native Node `--build-sea` packaging script.
- **Verification & automation** — writing/running `node:test` unit and E2E smoke tests, CSP checks, documentation updates, and GitHub Actions workflows (Pages deploy & multi-OS binary releases).
- **Code navigation** — maintaining a local AST knowledge graph (`graphify-out/`, gitignored) to scope edits cleanly.

All cryptographic design choices, releases, and final changes were reviewed and verified against automated tests before publishing.
