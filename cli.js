#!/usr/bin/env node
/**
 * Project Chameleon — Zero-dependency CLI helper.
 * Reuses public/assets/js/{crypto,codec,mp3-stego}.js directly.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const CryptoMod = require("./public/assets/js/crypto.js");
const Codec = require("./public/assets/js/codec.js");
const MP3Stego = require("./public/assets/js/mp3-stego.js");

const VALID_MODES = new Set([
    "stealth",
    "standard",
    "inter-frame",
    "eof-append",
    "id3-priv"
]);

function usage() {
    return [
        "Project Chameleon CLI (zero-dependency MP3 steganography)",
        "",
        "Usage:",
        "  node cli.js info <file.mp3>",
        "  node cli.js embed <in.mp3> (-m <text> | -f <secret>) [options]",
        "  node cli.js extract <in.mp3> [options]",
        "",
        "Embed options:",
        "  -m, --message <text>      Secret UTF-8 text message",
        "  -f, --file <path>         Secret file to hide",
        "  -o, --out <out.mp3>       Output path (default: <in>-stego.mp3)",
        "      --mode <mode>         stealth | standard | inter-frame | eof-append | id3-priv (default: standard)",
        "  -p, --password <pwd>      Password (min 8 chars; or CHAMELEON_PASSWORD env)",
        "      --scatter             Keyed frame scattering (frame-header modes + password)",
        "      --no-compress         Disable deflate-raw compression",
        "",
        "Extract options:",
        "  -p, --password <pwd>      Decryption/unscatter password (or CHAMELEON_PASSWORD env)",
        "  -o, --out <path>          Output path (default: stdout for text, basename for files)",
        "      --force               Allow overwriting existing output file"
    ].join("\n");
}

function sha256Hex(bytes) {
    return crypto.createHash("sha256").update(bytes).digest("hex");
}

function parseFlags(argv) {
    const positional = [];
    const flags = { compress: true, scatter: false, force: false };

    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === "-h" || arg === "--help") {
            flags.help = true;
        } else if (arg === "--scatter") {
            flags.scatter = true;
        } else if (arg === "--no-compress") {
            flags.compress = false;
        } else if (arg === "--force") {
            flags.force = true;
        } else if (arg === "-m" || arg === "--message") {
            flags.message = requireVal(argv, ++i, arg);
        } else if (arg === "-f" || arg === "--file") {
            flags.file = requireVal(argv, ++i, arg);
        } else if (arg === "-o" || arg === "--out") {
            flags.out = requireVal(argv, ++i, arg);
        } else if (arg === "--mode") {
            flags.mode = requireVal(argv, ++i, arg);
        } else if (arg === "-p" || arg === "--password") {
            flags.password = requireVal(argv, ++i, arg);
        } else if (arg.startsWith("-")) {
            throw new Error("Unknown flag: " + arg);
        } else {
            positional.push(arg);
        }
    }
    return { positional, flags };
}

function requireVal(argv, idx, flag) {
    if (idx >= argv.length) throw new Error("Missing value for " + flag);
    return argv[idx];
}

function readMp3(filePath) {
    if (!filePath) throw new Error("Missing MP3 file path.");
    const raw = fs.readFileSync(filePath);
    const bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    return {
        bytes,
        stego: new MP3Stego(path.basename(filePath), bytes)
    };
}

function modeToOpts(mode) {
    const m = mode || "standard";
    if (!VALID_MODES.has(m)) {
        throw new Error("Invalid --mode '" + m + "'. Use: stealth, standard, inter-frame, eof-append, id3-priv.");
    }
    const isFrame = m === "stealth" || m === "standard";
    return {
        mode: m,
        storage: isFrame ? "frame-header" : m,
        stealth: m === "stealth",
        isFrameHeader: isFrame
    };
}

function storageLabel(info) {
    if (info.storage === "id3-priv") return "ID3v2 PRIV";
    if (info.storage === "eof-append") return "EOF Append";
    if (info.storage === "inter-frame") return "Inter-Frame";
    return info.stealth ? "Stealth" : "Standard";
}

function cmdInfo(filePath) {
    const { bytes, stego } = readMp3(filePath);
    const meta = stego.getMetadata();
    const info = stego.getEmbeddedInfo();

    console.log("File:         " + path.basename(filePath));
    console.log("Size:         " + meta.byteLength + " B");
    console.log("SHA-256:      " + sha256Hex(bytes));
    console.log("Format:       MPEG-" + meta.mpegVersion + " Layer III · " + meta.frameCount + " frames · " + meta.durationSeconds.toFixed(2) + " s");
    console.log("Capacity:     stealth=" + stego.getCapacityBytes(true) + " B, standard=" + stego.getCapacityBytes(false) + " B, inter-frame=" + stego.getInterFrameCapacityBytes() + " B, eof-append=" + MP3Stego.EOF_MAX_PAYLOAD + " B, id3-priv=" + MP3Stego.ID3_MAX_PAYLOAD + " B");

    if (info) {
        const tags = [
            storageLabel(info),
            info.isFile ? "file" : "text",
            info.encrypted ? "encrypted" : "unencrypted"
        ];
        if (info.scattered) tags.push("scattered");
        if (info.compressed) tags.push("compressed");
        console.log("Embedded:     CHM1 · " + info.length + " B · " + tags.join(" · "));
    } else {
        console.log("Embedded:     none");
    }
}

async function cmdEmbed(filePath, flags) {
    const hasMsg = flags.message !== undefined;
    const hasFile = flags.file !== undefined;
    if (hasMsg === hasFile) {
        throw new Error("Specify exactly one of --message (-m) or --file (-f).");
    }

    const choice = modeToOpts(flags.mode);
    const password = flags.password !== undefined ? flags.password : (process.env.CHAMELEON_PASSWORD || "");
    if (flags.scatter && !choice.isFrameHeader) {
        throw new Error("--scatter applies only to stealth/standard frame-header modes.");
    }
    if (flags.scatter && !password) {
        throw new Error("--scatter requires a password (--password or CHAMELEON_PASSWORD).");
    }
    if (password && password.length < CryptoMod.MIN_PASSWORD_LENGTH) {
        throw new Error("Password must be at least " + CryptoMod.MIN_PASSWORD_LENGTH + " characters.");
    }

    const { bytes: origBytes, stego } = readMp3(filePath);
    if (stego.getEmbeddedInfo()) {
        throw new Error("Input MP3 already contains a CHM1 payload.");
    }

    let rawPayload;
    if (hasFile) {
        const buf = fs.readFileSync(flags.file);
        rawPayload = Codec.packFile(path.basename(flags.file), "", new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
    } else {
        if (flags.message.length === 0) throw new Error("Message cannot be empty.");
        rawPayload = new TextEncoder().encode(flags.message);
    }

    const comp = flags.compress ? await Codec.compressIfSmaller(rawPayload) : { bytes: rawPayload, compressed: false };
    const finalPayload = password ? await CryptoMod.encrypt(comp.bytes, password) : comp.bytes;

    const embedOpts = {
        storage: choice.storage,
        encrypted: Boolean(password),
        compressed: comp.compressed,
        stealth: choice.stealth,
        isFile: hasFile,
        scattered: flags.scatter
    };
    if (flags.scatter) {
        const ctx = stego.getScatterContext(finalPayload, embedOpts);
        embedOpts.scatterSeed = await CryptoMod.deriveScatterSeed(password, ctx);
    }

    stego.embed(finalPayload, embedOpts);
    const outBytes = stego.getRaw();
    const outPath = flags.out || path.join(path.dirname(filePath), stego.getOutputFileName());
    if (fs.existsSync(outPath) && !flags.force) {
        throw new Error("Output already exists: " + outPath + " (use --force to overwrite).");
    }
    fs.writeFileSync(outPath, outBytes);

    const delta = outBytes.length - origBytes.length;
    console.log("Wrote:        " + outPath);
    console.log("Mode:         " + storageLabel({ storage: choice.storage, stealth: choice.stealth }) + (flags.scatter ? " + scattered" : ""));
    console.log("Payload:      " + finalPayload.length + " B" + (comp.compressed ? " (compressed from " + rawPayload.length + " B)" : "") + (password ? " · AES-256-GCM" : " · unencrypted"));
    console.log("Size diff:    " + origBytes.length + " B → " + outBytes.length + " B (" + (delta >= 0 ? "+" : "") + delta + " B)");
    console.log("Orig SHA-256: " + sha256Hex(origBytes));
    console.log("Out  SHA-256: " + sha256Hex(outBytes));
}

async function cmdExtract(filePath, flags) {
    const { stego } = readMp3(filePath);
    const info = stego.getEmbeddedInfo();
    if (!info) {
        throw new Error("No CHM1 payload found in " + filePath);
    }

    const password = flags.password !== undefined ? flags.password : (process.env.CHAMELEON_PASSWORD || "");
    const needsPwd = info.encrypted || info.scattered;
    if (needsPwd && !password) {
        throw new Error("Password required (--password or CHAMELEON_PASSWORD).");
    }

    const extractOpts = {};
    if (info.scattered) {
        extractOpts.scatterSeed = await CryptoMod.deriveScatterSeed(password, info.rawHeader);
    }

    const result = stego.extract(extractOpts);
    let payload = result.encrypted ? await CryptoMod.decrypt(result.bytes, password) : result.bytes;
    if (result.compressed) payload = await Codec.decompress(payload);

    if (result.isFile) {
        const unpacked = Codec.unpackFile(payload);
        // Strip any directory components from embedded filename to prevent path traversal.
        const safeName = path.basename(unpacked.fileName || "secret.bin");
        const outPath = flags.out || safeName;
        if (fs.existsSync(outPath) && !flags.force) {
            throw new Error("Output already exists: " + outPath + " (use --force to overwrite).");
        }
        fs.writeFileSync(outPath, unpacked.bytes);
        console.log("Extracted file: " + outPath + " (" + unpacked.bytes.length + " B)");
        return;
    }

    const text = new TextDecoder().decode(payload);
    if (flags.out) {
        if (fs.existsSync(flags.out) && !flags.force) {
            throw new Error("Output already exists: " + flags.out + " (use --force to overwrite).");
        }
        fs.writeFileSync(flags.out, text, "utf8");
        console.log("Extracted text: " + flags.out + " (" + payload.length + " B)");
    } else {
        process.stdout.write(text + "\n");
    }
}

async function main() {
    const { positional, flags } = parseFlags(process.argv.slice(2));
    const cmd = positional[0];
    if (flags.help || !cmd) {
        console.log(usage());
        return;
    }

    if (cmd === "info") {
        cmdInfo(positional[1]);
    } else if (cmd === "embed") {
        await cmdEmbed(positional[1], flags);
    } else if (cmd === "extract") {
        await cmdExtract(positional[1], flags);
    } else {
        throw new Error("Unknown command: " + cmd + "\n\n" + usage());
    }
}

main().catch((err) => {
    console.error("Error: " + (err && err.message ? err.message : String(err)));
    process.exitCode = 1;
});
