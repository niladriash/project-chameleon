"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const MP3Parser = require("../public/assets/js/mp3-parser.js");
const MP3Stego = require("../public/assets/js/mp3-stego.js");
const ChameleonCrypto = require("../public/assets/js/crypto.js");

/**
 * Build a synthetic valid MPEG-1 Layer III 128 kbps 44.1 kHz MP3 buffer
 * (frame length = 417 bytes, unpadded). Optionally prepend an ID3v2 header
 * and append an ID3v1 tag.
 */
function buildSyntheticMP3(frameCount, opts = {}) {
    const {
        mpegVersion = "1",
        id3v2 = false,
        id3v1 = false,
        garbagePrefix = 0
    } = opts;

    // Frame header bytes:
    // MPEG-1 Layer III 128 kbps 44.1 kHz => FF FB 90 00 (417 bytes/frame)
    // MPEG-2 Layer III  64 kbps 22.05 kHz => FF F3 80 00 (208 bytes/frame)
    const isMpeg1 = mpegVersion === "1";
    const header = isMpeg1 ? [0xFF, 0xFB, 0x90, 0x00] : [0xFF, 0xF3, 0x80, 0x00];
    const frameLen = isMpeg1 ? 417 : 208;

    const id3v2Bytes = [];
    if (id3v2) {
        const bodyLen = 32; // synchsafe encoding fits in 1 byte
        id3v2Bytes.push(0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, bodyLen);
        for (let i = 0; i < bodyLen; i++) id3v2Bytes.push(0x00);
    }

    const prefix = new Uint8Array(garbagePrefix).fill(0xAA);
    const id3v1Bytes = id3v1 ? new Uint8Array(128) : new Uint8Array(0);
    if (id3v1) {
        id3v1Bytes[0] = 0x54; // T
        id3v1Bytes[1] = 0x41; // A
        id3v1Bytes[2] = 0x47; // G
    }

    const total = id3v2Bytes.length + prefix.length + frameCount * frameLen + id3v1Bytes.length;
    const buf = new Uint8Array(total);
    let offset = 0;
    buf.set(id3v2Bytes, offset);
    offset += id3v2Bytes.length;
    buf.set(prefix, offset);
    offset += prefix.length;

    for (let f = 0; f < frameCount; f++) {
        buf.set(header, offset);
        buf[offset + 4] = f & 0xFF;
        offset += frameLen;
    }

    buf.set(id3v1Bytes, offset);
    return buf;
}

test("MP3Parser handles MPEG-1 with ID3v2, garbage prefix, and ID3v1", () => {
    const raw = buildSyntheticMP3(150, { id3v2: true, id3v1: true, garbagePrefix: 17 });
    const parser = new MP3Parser(raw);
    const meta = parser.getMetadata();

    assert.equal(meta.frameCount, 150);
    assert.equal(meta.mpegVersion, "1");
    assert.equal(meta.sampleRate, 44100);
    assert.ok(meta.durationSeconds > 3.5);
});

test("MP3Parser handles MPEG-2 Layer III frames", () => {
    const raw = buildSyntheticMP3(140, { mpegVersion: "2" });
    const parser = new MP3Parser(raw);
    const meta = parser.getMetadata();

    assert.equal(meta.frameCount, 140);
    assert.equal(meta.mpegVersion, "2");
    assert.equal(meta.sampleRate, 22050);
});

test("MP3Parser rejects invalid/empty data without looping", () => {
    assert.throws(() => new MP3Parser(new Uint8Array(64).fill(0xFF)), /No valid MP3/);
    assert.throws(() => new MP3Parser(new Uint8Array(0)), /No valid MP3/);
});

test("MP3Stego detects unmodified files cleanly and guards short files", () => {
    const clean = buildSyntheticMP3(200);
    const stegoClean = new MP3Stego("song.mp3", clean);
    assert.equal(stegoClean.isModified(), false);
    assert.equal(stegoClean.getOutputFileName(), "song-stego.mp3");

    const tiny = buildSyntheticMP3(50);
    const stegoTiny = new MP3Stego("tiny.mp3", tiny);
    assert.equal(stegoTiny.getCapacityBytes(false), 0);
    assert.equal(stegoTiny.getCapacityBytes(true), 0);
    assert.throws(() => stegoTiny.embed(new Uint8Array([1, 2, 3])), /too short/);
});

test("MP3Stego round-trips UTF-8 payload in Standard mode (5 bits/frame)", () => {
    const raw = buildSyntheticMP3(260);
    const message = "Hello Chameleon! 🔒 UTF-8 日本語 test.";
    const bytes = new TextEncoder().encode(message);

    const writer = new MP3Stego("demo.mp3", raw);
    writer.embed(bytes, { encrypted: false, stealth: false });

    const reader = new MP3Stego("demo-stego.mp3", writer.getRaw());
    assert.equal(reader.isModified(), true);
    const info = reader.getEmbeddedInfo();
    assert.equal(info.encrypted, false);
    assert.equal(info.stealth, false);
    assert.equal(info.length, bytes.length);

    const extracted = reader.extract();
    assert.equal(new TextDecoder().decode(extracted.bytes), message);
});

test("MP3Stego round-trips payload in Stealth mode (1 bit/frame, private bit only)", () => {
    const raw = buildSyntheticMP3(300);
    const message = "Stealth mode secret!";
    const bytes = new TextEncoder().encode(message);

    const writer = new MP3Stego("stealth.mp3", raw);
    writer.embed(bytes, { encrypted: false, stealth: true });

    // Confirm byte 3 (copyright/original/emphasis) was never modified on any frame.
    const origParser = new MP3Parser(raw);
    const modParser = new MP3Parser(writer.getRaw());
    for (let i = 0; i < origParser.getFrameCount(); i++) {
        assert.equal(modParser.getHeaderBytes(i)[1], origParser.getHeaderBytes(i)[1]);
    }

    const reader = new MP3Stego("stealth-stego.mp3", writer.getRaw());
    const extracted = reader.extract();
    assert.equal(extracted.stealth, true);
    assert.equal(new TextDecoder().decode(extracted.bytes), message);
});

test("MP3Stego detects tampered payload via CRC-32", () => {
    const raw = buildSyntheticMP3(220);
    const writer = new MP3Stego("check.mp3", raw);
    writer.embed(new TextEncoder().encode("integrity test"), { stealth: false });

    const tampered = new Uint8Array(writer.getRaw());
    const parser = new MP3Parser(tampered);
    // Flip a payload bit after the 104-frame header
    const h = parser.getHeaderBytes(MP3Stego.HEADER_FRAMES + 2);
    parser.setHeaderBytes(MP3Stego.HEADER_FRAMES + 2, h[0], h[1] ^ 0x01);

    const reader = new MP3Stego("tampered.mp3", parser.getRaw());
    assert.throws(() => reader.extract(), /CRC-32 mismatch/);
});

test("ChameleonCrypto encrypts, decrypts, and rejects wrong password/tampering", async () => {
    const secret = "Top secret payload 🦎";
    const plain = new TextEncoder().encode(secret);

    assert.equal(ChameleonCrypto.OVERHEAD_BYTES, 44);
    await assert.rejects(() => ChameleonCrypto.encrypt(plain, "short"), /at least 8/);

    const encrypted = await ChameleonCrypto.encrypt(plain, "correct-horse-battery");
    assert.equal(encrypted.length, plain.length + ChameleonCrypto.OVERHEAD_BYTES);

    const decrypted = await ChameleonCrypto.decrypt(encrypted, "correct-horse-battery");
    assert.equal(new TextDecoder().decode(decrypted), secret);

    await assert.rejects(
        () => ChameleonCrypto.decrypt(encrypted, "wrong-password-123"),
        /Decryption failed/
    );

    const tampered = new Uint8Array(encrypted);
    tampered[tampered.length - 1] ^= 0xFF;
    await assert.rejects(
        () => ChameleonCrypto.decrypt(tampered, "correct-horse-battery"),
        /Decryption failed/
    );
});

test("End-to-end encrypted embed + extract inside MP3Stego", async () => {
    const raw = buildSyntheticMP3(300);
    const secret = "End-to-end encrypted inside MPEG-1 MP3!";
    const plain = new TextEncoder().encode(secret);
    const encrypted = await ChameleonCrypto.encrypt(plain, "strong-passphrase-42");

    const writer = new MP3Stego("e2e.mp3", raw);
    writer.embed(encrypted, { encrypted: true, stealth: false });

    const reader = new MP3Stego("e2e-stego.mp3", writer.getRaw());
    const extracted = reader.extract();
    assert.equal(extracted.encrypted, true);

    const decrypted = await ChameleonCrypto.decrypt(extracted.bytes, "strong-passphrase-42");
    assert.equal(new TextDecoder().decode(decrypted), secret);
});

test("MP3Stego rejects oversized payload cleanly", () => {
    const raw = buildSyntheticMP3(120);
    const stego = new MP3Stego("small.mp3", raw);
    const cap = stego.getCapacityBytes(false);
    assert.throws(() => stego.embed(new Uint8Array(cap + 1)), /exceeds MP3 capacity/);
});
