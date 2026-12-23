# Security Policy

## Scope & Architecture

Project Chameleon runs **100% locally in the browser** with zero backend services, zero analytics, and zero third-party JavaScript dependencies.

### Cryptographic Design (`js/crypto.js`)

- **Key Derivation**: `PBKDF2-HMAC-SHA256`, **210,000 iterations**, random **16-byte** salt per message.
- **Authenticated Encryption**: `AES-256-GCM`, random **12-byte** IV (nonce), **128-bit** authentication tag (`44 bytes` total overhead).
- **Tamper & Wrong-Password Detection**: GCM tag verification fails explicitly on wrong passwords or modified ciphertexts, and payload headers include an IEEE **CRC-32** checksum checked before decryption.

### Threat Model & Limitations

- **Steganographic detectability**: The `'CHM1'` header is deterministic for reliable detection. It provides *obscured embedded storage*, not defense against dedicated steganalysis tools or adversaries inspecting frame headers.
- **Transcoding**: Platforms that re-encode audio (messaging apps, streaming hosts) strip frame-header metadata and destroy embedded payloads.
- **Browser context**: Requires a secure context (`https://` or `http://localhost`) for the Web Crypto API (`crypto.subtle`).
- **CSP**: All HTML pages ship a restrictive `Content-Security-Policy` meta header (`script-src 'self'`, no inline scripts).

## Reporting a Vulnerability

Please report security issues privately via a GitHub Security Advisory on this repository (rather than opening a public issue) with reproduction steps and affected file/line references.
