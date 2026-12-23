"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const Codec = require("../public/assets/js/codec.js");
const ChameleonCrypto = require("../public/assets/js/crypto.js");
const MP3Parser = require("../public/assets/js/mp3-parser.js");
const MP3Stego = require("../public/assets/js/mp3-stego.js");

function buildMpeg1(frameCount) {
    const h = [0xFF, 0xFB, 0x90, 0x00]; // 128 kbps 44.1 kHz (417 B)
    const buf = new Uint8Array(frameCount * 417);
    for (let i = 0; i < frameCount; i++) buf.set(h, i * 417);
    return buf;
}

test("Codec compresses repetitive text and skips incompressible short data", async () => {
    const tiny = new TextEncoder().encode("hi");
    const rTiny = await Codec.compressIfSmaller(tiny);
    assert.equal(rTiny.compressed, false);
    assert.deepEqual(rTiny.bytes, tiny);

    const longText = "Project Chameleon steganography payload! ".repeat(20);
    const raw = new TextEncoder().encode(longText);
    const rLong = await Codec.compressIfSmaller(raw);
    assert.equal(rLong.compressed, true);
    assert.ok(rLong.bytes.length < raw.length * 0.35);

    const restored = await Codec.decompress(rLong.bytes);
    assert.equal(new TextDecoder().decode(restored), longText);
});

test("Codec packs and unpacks binary file envelope with Unicode filename", () => {
    const binary = new Uint8Array([0x00, 0xFF, 0x10, 0x7F, 0x80, 0xAB, 0xCD]);
    const packed = Codec.packFile("secret-🦎.json", "application/json", binary);
    const unpacked = Codec.unpackFile(packed);

    assert.equal(unpacked.fileName, "secret-🦎.json");
    assert.equal(unpacked.mimeType, "application/json");
    assert.deepEqual(unpacked.bytes, binary);

    // Fallback MIME when empty
    const packedNoMime = Codec.packFile("note.bin", "", binary);
    assert.equal(Codec.unpackFile(packedNoMime).mimeType, "application/octet-stream");
});

test("Full pipeline: file -> compress -> AES-GCM encrypt -> embed -> extract -> decrypt -> decompress -> unpack", async () => {
    const textContent = JSON.stringify({ key: "chameleon", items: Array(15).fill("alpha-beta-gamma") });
    const fileBytes = new TextEncoder().encode(textContent);
    const envelope = Codec.packFile("payload.json", "application/json", fileBytes);

    const comp = await Codec.compressIfSmaller(envelope);
    assert.equal(comp.compressed, true);

    const enc = await ChameleonCrypto.encrypt(comp.bytes, "super-secret-pass");
    const mp3 = buildMpeg1(500);
    const writer = new MP3Stego("cover.mp3", mp3);
    writer.embed(enc, { encrypted: true, compressed: true, isFile: true, stealth: false });

    const reader = new MP3Stego("cover-stego.mp3", writer.getRaw());
    const info = reader.getEmbeddedInfo();
    assert.equal(info.encrypted, true);
    assert.equal(info.compressed, true);
    assert.equal(info.isFile, true);
    assert.equal(info.stealth, false);

    const extracted = reader.extract();
    const dec = await ChameleonCrypto.decrypt(extracted.bytes, "super-secret-pass");
    const decomp = await Codec.decompress(dec);
    const unpacked = Codec.unpackFile(decomp);

    assert.equal(unpacked.fileName, "payload.json");
    assert.equal(unpacked.mimeType, "application/json");
    assert.equal(new TextDecoder().decode(unpacked.bytes), textContent);
});

test("MP3Parser handles MPEG-2.5, ID3v2.4 footer flag, and mid-stream corrupt frames", () => {
    // MPEG-2.5 Layer III 32 kbps 11025 Hz => 208 B/frame
    const h25 = [0xFF, 0xE3, 0x40, 0x00];
    const buf25 = new Uint8Array(130 * 208);
    for (let i = 0; i < 130; i++) buf25.set(h25, i * 208);
    const p25 = new MP3Parser(buf25);
    assert.equal(p25.getMetadata().mpegVersion, "2.5");
    assert.equal(p25.getMetadata().sampleRate, 11025);
    assert.equal(p25.getFrameCount(), 130);

    // MIME & output filename
    const st = new MP3Stego("track.MP3", buf25);
    assert.equal(st.toBlob().type, "audio/mpeg");
    assert.equal(st.getOutputFileName(), "track-stego.mp3");

    // ID3v2.4 footer flag (0x10)
    const h1 = [0xFF, 0xFB, 0x90, 0x00];
    const id3 = new Uint8Array(10 + 16 + 10 + 10 * 417);
    id3.set([0x49, 0x44, 0x33, 0x04, 0x00, 0x10, 0x00, 0x00, 0x00, 16], 0);
    for (let i = 0; i < 10; i++) id3.set(h1, 36 + i * 417);
    assert.equal(new MP3Parser(id3).getFrameCount(), 10);

    // Mid-stream zero-bitrate & reserved-version bytes skipped safely
    const bad = new Uint8Array(40);
    bad.set([0xFF, 0xFB, 0x00, 0x00], 0);
    bad.set([0xFF, 0xFB, 0xFC, 0x00], 4);
    bad.set([0xFF, 0xEA, 0x90, 0x00], 8);
    const mix = new Uint8Array(60 * 417 + bad.length + 60 * 417);
    for (let i = 0; i < 60; i++) mix.set(h1, i * 417);
    mix.set(bad, 60 * 417);
    for (let i = 0; i < 60; i++) mix.set(h1, 60 * 417 + bad.length + i * 417);
    assert.equal(new MP3Parser(mix).getFrameCount(), 120);
});

test("Keyed frame scattering hides order and fails with wrong password", async () => {
    const raw = buildMpeg1(700);
    const msg = new TextEncoder().encode("Scattered secret message!");
    const password = "scatter-password-99";
    const enc = await ChameleonCrypto.encrypt(msg, password);

    const writer = new MP3Stego("scat.mp3", raw);
    const opts = { encrypted: true, stealth: true, scattered: true };
    const ctx = writer.getScatterContext(enc, opts);
    const seed = await ChameleonCrypto.deriveScatterSeed(password, ctx);
    writer.embed(enc, { ...opts, scatterSeed: seed });

    // Confirm permutation is non-sequential
    const order = MP3Stego.computeScatterOrder(700 - MP3Stego.HEADER_FRAMES, seed);
    assert.ok(order[0] !== 0 || order[1] !== 1);

    // Extract with right password
    const reader = new MP3Stego("scat-stego.mp3", writer.getRaw());
    const info = reader.getEmbeddedInfo();
    assert.equal(info.scattered, true);
    assert.equal(info.stealth, true);
    const rightSeed = await ChameleonCrypto.deriveScatterSeed(password, info.rawHeader);
    const extracted = reader.extract({ scatterSeed: rightSeed });
    const dec = await ChameleonCrypto.decrypt(extracted.bytes, password);
    assert.equal(new TextDecoder().decode(dec), "Scattered secret message!");

    // Missing seed throws clearly
    assert.throws(() => reader.extract(), /Password is required/);

    // Wrong password fails scatter CRC-32 check
    const wrongSeed = await ChameleonCrypto.deriveScatterSeed("wrong-password-11", info.rawHeader);
    assert.throws(() => reader.extract({ scatterSeed: wrongSeed }), /CRC-32 mismatch/);
});

test("ID3v2 PRIV stores 64 KB binary file in tiny MP3 with zero audio frame changes", async () => {
    const tinyMp3 = buildMpeg1(20); // Way too small for frame-header mode!
    const largeBinary = new Uint8Array(64 * 1024);
    for (let i = 0; i < largeBinary.length; i++) largeBinary[i] = (i * 37) & 0xFF;

    const envelope = Codec.packFile("big.bin", "application/octet-stream", largeBinary);
    const enc = await ChameleonCrypto.encrypt(envelope, "id3-priv-pass-42");

    const writer = new MP3Stego("tiny.mp3", tinyMp3);
    writer.embed(enc, { storage: "id3-priv", encrypted: true, isFile: true });
    const stegoBytes = writer.getRaw();

    // Audio frames remain byte-for-byte identical at the tail.
    assert.deepEqual(stegoBytes.subarray(stegoBytes.length - tinyMp3.length), tinyMp3);

    const reader = new MP3Stego("tiny-stego.mp3", stegoBytes);
    const info = reader.getEmbeddedInfo();
    assert.equal(info.storage, "id3-priv");
    assert.equal(info.encrypted, true);
    assert.equal(info.isFile, true);

    const extracted = reader.extract();
    const dec = await ChameleonCrypto.decrypt(extracted.bytes, "id3-priv-pass-42");
    const unpacked = Codec.unpackFile(dec);
    assert.equal(unpacked.fileName, "big.bin");
    assert.deepEqual(unpacked.bytes, largeBinary);
});

test("ID3v2 PRIV preserves existing ID3v2.3 metadata frame", () => {
    const audio = buildMpeg1(25);
    // Minimal ID3v2.3 tag with one TIT2 frame ("Hi")
    const tit2 = new Uint8Array([
        0x54, 0x49, 0x54, 0x32, // "TIT2"
        0x00, 0x00, 0x00, 0x03, // size 3
        0x00, 0x00,             // flags
        0x00, 0x48, 0x69        // encoding 0 + "Hi"
    ]);
    const mp3 = new Uint8Array(10 + tit2.length + audio.length);
    mp3.set([0x49, 0x44, 0x33, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, tit2.length], 0);
    mp3.set(tit2, 10);
    mp3.set(audio, 10 + tit2.length);

    const payload = new TextEncoder().encode("preserved metadata test");
    const writer = new MP3Stego("tagged.mp3", mp3);
    writer.embed(payload, { storage: "id3-priv" });
    const out = writer.getRaw();

    // Confirm existing ID3v2.3 TIT2 frame is still present verbatim.
    assert.deepEqual(out.subarray(10, 10 + tit2.length), tit2);

    const reader = new MP3Stego("tagged-stego.mp3", out);
    assert.equal(reader.getEmbeddedInfo().storage, "id3-priv");
    assert.equal(new TextDecoder().decode(reader.extract().bytes), "preserved metadata test");
});
