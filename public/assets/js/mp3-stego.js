/**
 * Project Chameleon — Hardened MP3 Steganography Engine.
 *
 * Supports three storage modes sharing one 13-byte 'CHM1' header format:
 *   Header (13 bytes):
 *     [0..3]  Magic bytes 'CHM1' (0x43 0x48 0x4D 0x31) — 2^-32 false-positive rate
 *     [4]     Flags:
 *               0x01 = FLAG_ENCRYPTED  (PBKDF2-SHA256 + AES-256-GCM)
 *               0x02 = FLAG_COMPRESSED (deflate-raw before encryption)
 *               0x04 = FLAG_STEALTH    (1 bit/frame private bit only)
 *               0x08 = FLAG_FILE       (binary file envelope)
 *               0x10 = FLAG_SCATTERED  (password-keyed Fisher-Yates frame order)
 *     [5..8]  Payload length in bytes (uint32 big-endian)
 *     [9..12] IEEE CRC-32 of payload bytes (uint32 big-endian)
 *
 * Storage backends:
 *   - "frame-header":
 *       Frames [0..103] hold the 13-byte header in the MPEG private bit (1 bit/frame).
 *       Frames [104..]  hold payload in Standard (5 bits/frame) or Stealth (1 bit/frame),
 *       sequentially or in password-keyed Fisher-Yates order (FLAG_SCATTERED).
 *   - "id3-priv":
 *       High-capacity ID3v2 PRIV frame (owner: "chameleon\0") containing header + payload.
 *       Preserves existing ID3v2.3/v2.4 metadata and leaves all audio frames untouched.
 *   - "eof-append":
 *       Appends [payload | 13-byte 'CHM1' header] after the last MP3 frame (before any
 *       trailing ID3v1 TAG). Leaves all audio frames and ID3v2 tags untouched.
 *   - "inter-frame":
 *       Distributes [13-byte 'CHM1' header | payload] as sync-safe ASCII Base64 chunks
 *       (zero 0xFF bytes) prefixed with "\0CH1" + len evenly between MP3 frames.
 */
(function (root) {
    "use strict";

    var MAGIC = [0x43, 0x48, 0x4D, 0x31]; // "CHM1"
    var HEADER_BYTES = 13;
    var HEADER_FRAMES = HEADER_BYTES * 8; // 104 frames (1 bit/frame in private bit)

    var FLAG_ENCRYPTED = 0x01;
    var FLAG_COMPRESSED = 0x02;
    var FLAG_STEALTH = 0x04;
    var FLAG_FILE = 0x08;
    var FLAG_SCATTERED = 0x10;

    var PRIV_OWNER = [0x63, 0x68, 0x61, 0x6D, 0x65, 0x6C, 0x65, 0x6F, 0x6E, 0x00]; // "chameleon\0"
    var ID3_MAX_PAYLOAD = 20 * 1024 * 1024; // 20 MB safety cap for browser memory
    var EOF_MAX_PAYLOAD = 20 * 1024 * 1024; // 20 MB safety cap
    var INTER_FRAME_MAX_PAYLOAD = 5 * 1024 * 1024; // 5 MB safety cap
    var INTER_FRAME_MARKER = [0x00, 0x43, 0x48, 0x31]; // "\0CH1" (sync-safe: all < 0x80)
    var INTER_FRAME_CHUNK_CHARS = 64; // <= 64 Base64 chars per chunk (no 0xFF syncwords)
    var INTER_FRAME_MAX_CHUNKS_PER_GAP = 12; // <= 828 B per gap (well below 4096 B resync limit)
    var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    function encodeBase64Bytes(bytes) {
        var out = "";
        var i = 0;
        while (i < bytes.length) {
            var a = bytes[i++];
            var b = i < bytes.length ? bytes[i++] : NaN;
            var c = i < bytes.length ? bytes[i++] : NaN;
            var e1 = a >> 2;
            var e2 = ((a & 3) << 4) | (isNaN(b) ? 0 : b >> 4);
            var e3 = isNaN(b) ? 64 : (((b & 15) << 2) | (isNaN(c) ? 0 : c >> 6));
            var e4 = isNaN(c) ? 64 : (c & 63);
            out += B64_CHARS.charAt(e1) + B64_CHARS.charAt(e2) +
                (e3 === 64 ? "=" : B64_CHARS.charAt(e3)) +
                (e4 === 64 ? "=" : B64_CHARS.charAt(e4));
        }
        return out;
    }

    function decodeBase64Bytes(str) {
        var clean = str.replace(/[^A-Za-z0-9+/=]/g, "");
        if (clean.length === 0 || (clean.length % 4) !== 0) return null;
        var pad = clean.endsWith("==") ? 2 : (clean.endsWith("=") ? 1 : 0);
        var outLen = (clean.length * 3) / 4 - pad;
        var out = new Uint8Array(outLen);
        var o = 0;
        for (var i = 0; i < clean.length; i += 4) {
            var e1 = B64_CHARS.indexOf(clean.charAt(i));
            var e2 = B64_CHARS.indexOf(clean.charAt(i + 1));
            var c3 = clean.charAt(i + 2);
            var c4 = clean.charAt(i + 3);
            var e3 = c3 === "=" ? 0 : B64_CHARS.indexOf(c3);
            var e4 = c4 === "=" ? 0 : B64_CHARS.indexOf(c4);
            if (e1 < 0 || e2 < 0 || (c3 !== "=" && e3 < 0) || (c4 !== "=" && e4 < 0)) return null;
            out[o++] = (e1 << 2) | (e2 >> 4);
            if (c3 !== "=") out[o++] = ((e2 & 15) << 4) | (e3 >> 2);
            if (c4 !== "=") out[o++] = ((e3 & 3) << 6) | e4;
        }
        return out;
    }

    function findEofTrailer(buf, audioEnd) {
        if (audioEnd < HEADER_BYTES) return null;
        var headerStart = audioEnd - HEADER_BYTES;
        var parsed = parseHeaderBytes(buf.subarray(headerStart, audioEnd));
        if (!parsed) return null;
        var payloadStart = headerStart - parsed.length;
        if (payloadStart < 0) return null;
        return {
            info: parsed,
            payloadStart: payloadStart,
            payloadEnd: headerStart
        };
    }

    function findInterFramePayload(buf, parser) {
        var count = parser.getFrameCount();
        if (count < 2) return null;
        var b64 = "";
        for (var i = 0; i < count - 1; i++) {
            var cur = parser.getFrameBounds(i);
            var next = parser.getFrameBounds(i + 1);
            var gapStart = cur.offset + cur.length;
            var gapEnd = next.offset;
            var pos = gapStart;
            while (pos + 5 <= gapEnd) {
                if (matchesBytes(buf, pos, INTER_FRAME_MARKER)) {
                    var chunkLen = buf[pos + 4];
                    var dataStart = pos + 5;
                    var dataEnd = dataStart + chunkLen;
                    if (chunkLen > 0 && chunkLen <= 127 && dataEnd <= gapEnd) {
                        for (var c = dataStart; c < dataEnd; c++) {
                            b64 += String.fromCharCode(buf[c]);
                        }
                        pos = dataEnd;
                        continue;
                    }
                }
                pos++;
            }
        }
        if (!b64) return null;
        var decoded = decodeBase64Bytes(b64);
        if (!decoded || decoded.length < HEADER_BYTES) return null;
        var parsed = parseHeaderBytes(decoded.subarray(0, HEADER_BYTES));
        if (!parsed) return null;
        if (HEADER_BYTES + parsed.length > decoded.length) return null;
        return {
            info: parsed,
            payload: decoded.subarray(HEADER_BYTES, HEADER_BYTES + parsed.length)
        };
    }

    var Parser = root.MP3Parser || (typeof require === "function" ? require("./mp3-parser.js") : null);

    // Precompute standard IEEE CRC-32 lookup table.
    var CRC_TABLE = (function () {
        var table = new Uint32Array(256);
        for (var i = 0; i < 256; i++) {
            var c = i;
            for (var j = 0; j < 8; j++) {
                c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
            }
            table[i] = c >>> 0;
        }
        return table;
    })();

    function crc32(bytes) {
        var crc = 0xFFFFFFFF;
        for (var i = 0; i < bytes.length; i++) {
            crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
        }
        return (crc ^ 0xFFFFFFFF) >>> 0;
    }

    function writeUint32BE(arr, offset, value) {
        arr[offset] = (value >>> 24) & 0xFF;
        arr[offset + 1] = (value >>> 16) & 0xFF;
        arr[offset + 2] = (value >>> 8) & 0xFF;
        arr[offset + 3] = value & 0xFF;
    }

    function readUint32BE(arr, offset) {
        return (
            ((arr[offset] << 24) |
                (arr[offset + 1] << 16) |
                (arr[offset + 2] << 8) |
                arr[offset + 3]) >>>
            0
        );
    }

    function intToSynchsafe(n) {
        return [
            (n >>> 21) & 0x7F,
            (n >>> 14) & 0x7F,
            (n >>> 7) & 0x7F,
            n & 0x7F
        ];
    }

    function synchsafeToInt(arr, offset) {
        return (
            ((arr[offset] & 0x7F) << 21) |
            ((arr[offset + 1] & 0x7F) << 14) |
            ((arr[offset + 2] & 0x7F) << 7) |
            (arr[offset + 3] & 0x7F)
        );
    }

    function buildFlags(options) {
        return (
            (options.encrypted ? FLAG_ENCRYPTED : 0) |
            (options.compressed ? FLAG_COMPRESSED : 0) |
            (options.stealth ? FLAG_STEALTH : 0) |
            (options.isFile ? FLAG_FILE : 0) |
            (options.scattered ? FLAG_SCATTERED : 0)
        );
    }

    function buildHeaderBytes(length, payloadCrc, flags) {
        var header = new Uint8Array(HEADER_BYTES);
        header.set(MAGIC, 0);
        header[4] = flags & 0xFF;
        writeUint32BE(header, 5, length);
        writeUint32BE(header, 9, payloadCrc);
        return header;
    }

    function parseHeaderBytes(header) {
        if (!header || header.length < HEADER_BYTES) return null;
        for (var m = 0; m < MAGIC.length; m++) {
            if (header[m] !== MAGIC[m]) return null;
        }
        var flags = header[4];
        return {
            rawHeader: new Uint8Array(header.subarray(0, HEADER_BYTES)),
            flags: flags,
            encrypted: (flags & FLAG_ENCRYPTED) !== 0,
            compressed: (flags & FLAG_COMPRESSED) !== 0,
            stealth: (flags & FLAG_STEALTH) !== 0,
            isFile: (flags & FLAG_FILE) !== 0,
            scattered: (flags & FLAG_SCATTERED) !== 0,
            length: readUint32BE(header, 5),
            crc32: readUint32BE(header, 9)
        };
    }

    function matchesBytes(buf, offset, pattern) {
        if (offset < 0 || offset + pattern.length > buf.length) return false;
        for (var i = 0; i < pattern.length; i++) {
            if (buf[offset + i] !== pattern[i]) return false;
        }
        return true;
    }

    /**
     * Search leading ID3v2.3/v2.4 tag for a Chameleon PRIV frame.
     * @param {Uint8Array} buf
     * @returns {{headerBytes: Uint8Array, payloadStart: number, payloadEnd: number} | null}
     */
    function findId3Priv(buf) {
        var pos = 0;
        while (pos + 10 <= buf.length && buf[pos] === 0x49 && buf[pos + 1] === 0x44 && buf[pos + 2] === 0x33) {
            var ver = buf[pos + 3];
            var flags = buf[pos + 5];
            var tagSize = synchsafeToInt(buf, pos + 6);
            var tagStart = pos + 10;
            var tagEnd = tagStart + tagSize;
            if (tagEnd > buf.length) break;

            // Only scan ID3v2.3 / v2.4 without unsynchronisation.
            if ((ver === 3 || ver === 4) && (flags & 0x80) === 0) {
                var fPos = tagStart;
                // Skip optional extended header
                if ((flags & 0x40) !== 0 && fPos + 4 <= tagEnd) {
                    var extSize = ver === 4 ? synchsafeToInt(buf, fPos) : readUint32BE(buf, fPos);
                    fPos += ver === 4 ? extSize : 4 + extSize;
                }
                while (fPos + 10 <= tagEnd) {
                    if (buf[fPos] === 0) break; // Tag padding reached
                    var isPriv =
                        buf[fPos] === 0x50 && buf[fPos + 1] === 0x52 &&
                        buf[fPos + 2] === 0x49 && buf[fPos + 3] === 0x56;
                    var fSize = ver === 4 ? synchsafeToInt(buf, fPos + 4) : readUint32BE(buf, fPos + 4);
                    var dataStart = fPos + 10;
                    var dataEnd = dataStart + fSize;
                    if (fSize <= 0 || dataEnd > tagEnd) break;

                    if (
                        isPriv &&
                        fSize >= PRIV_OWNER.length + HEADER_BYTES &&
                        matchesBytes(buf, dataStart, PRIV_OWNER)
                    ) {
                        var bodyStart = dataStart + PRIV_OWNER.length;
                        var parsed = parseHeaderBytes(buf.subarray(bodyStart, bodyStart + HEADER_BYTES));
                        if (parsed && bodyStart + HEADER_BYTES + parsed.length <= dataEnd) {
                            return {
                                info: parsed,
                                payloadStart: bodyStart + HEADER_BYTES,
                                payloadEnd: bodyStart + HEADER_BYTES + parsed.length
                            };
                        }
                    }
                    fPos = dataEnd;
                }
            }

            var footer = (flags & 0x10) !== 0 ? 10 : 0;
            pos = tagEnd + footer;
        }
        return null;
    }

    /**
     * Build a complete ID3v2 PRIV frame bytes array for v2.3 or v2.4.
     */
    function buildPrivFrame(version, headerBytes, payloadBytes) {
        var frameBodyLen = PRIV_OWNER.length + headerBytes.length + payloadBytes.length;
        var frame = new Uint8Array(10 + frameBodyLen);
        // "PRIV"
        frame[0] = 0x50; frame[1] = 0x52; frame[2] = 0x49; frame[3] = 0x56;
        if (version === 4) {
            frame.set(intToSynchsafe(frameBodyLen), 4);
        } else {
            writeUint32BE(frame, 4, frameBodyLen);
        }
        // Frame flags = 0x0000
        frame.set(PRIV_OWNER, 10);
        frame.set(headerBytes, 10 + PRIV_OWNER.length);
        frame.set(payloadBytes, 10 + PRIV_OWNER.length + headerBytes.length);
        return frame;
    }

    /**
     * Deterministic seeded PRNG (mulberry32) initialized from a 16-byte SHA-256 slice.
     */
    function createSeededRng(seedBytes) {
        if (!seedBytes || seedBytes.length < 4) {
            throw new Error("Scatter seed must be at least 4 bytes.");
        }
        var a = readUint32BE(seedBytes, 0) ^ (seedBytes.length >= 8 ? readUint32BE(seedBytes, 4) : 0);
        var b = seedBytes.length >= 12 ? readUint32BE(seedBytes, 8) : 0x9E3779B9;
        var c = seedBytes.length >= 16 ? readUint32BE(seedBytes, 12) : 0x85EBCA6B;
        var state = (a ^ b ^ c) >>> 0;
        return function () {
            state = (state + 0x6D2B79F5) >>> 0;
            var t = state;
            t = Math.imul(t ^ (t >>> 15), t | 1);
            t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
            return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
        };
    }

    /**
     * Compute a deterministic Fisher-Yates permutation of [0 .. count - 1].
     * @param {number} count
     * @param {Uint8Array} seedBytes
     * @returns {Uint32Array}
     */
    function computeScatterOrder(count, seedBytes) {
        var order = new Uint32Array(count);
        for (var i = 0; i < count; i++) order[i] = i;
        var rand = createSeededRng(seedBytes);
        for (var j = count - 1; j > 0; j--) {
            var k = Math.floor(rand() * (j + 1));
            var tmp = order[j];
            order[j] = order[k];
            order[k] = tmp;
        }
        return order;
    }

    function writePrivateBit(parser, frameIdx, bit) {
        var h = parser.getHeaderBytes(frameIdx);
        var b2 = (h[0] & 0xFE) | (bit & 0x01);
        parser.setHeaderBytes(frameIdx, b2, h[1]);
    }

    function readPrivateBit(parser, frameIdx) {
        return parser.getHeaderBytes(frameIdx)[0] & 0x01;
    }

    function writeFiveBits(parser, frameIdx, value) {
        var h = parser.getHeaderBytes(frameIdx);
        var b2 = (h[0] & 0xFE) | ((value >> 4) & 0x01);
        var b3 = (h[1] & 0xF0) | (value & 0x0F);
        parser.setHeaderBytes(frameIdx, b2, b3);
    }

    function readFiveBits(parser, frameIdx) {
        var h = parser.getHeaderBytes(frameIdx);
        return ((h[0] & 0x01) << 4) | (h[1] & 0x0F);
    }

    function bytesToBitReader(bytes) {
        var bitPos = 0;
        var totalBits = bytes.length * 8;
        return {
            read: function (count) {
                var val = 0;
                for (var i = 0; i < count; i++) {
                    val <<= 1;
                    if (bitPos < totalBits) {
                        var byteIdx = bitPos >> 3;
                        var shift = 7 - (bitPos & 7);
                        val |= (bytes[byteIdx] >> shift) & 1;
                        bitPos++;
                    }
                }
                return val;
            }
        };
    }

    function createBitWriter(targetByteLength) {
        var out = new Uint8Array(targetByteLength);
        var bitPos = 0;
        var totalBits = targetByteLength * 8;
        return {
            write: function (val, count) {
                for (var i = count - 1; i >= 0; i--) {
                    if (bitPos >= totalBits) return;
                    if ((val >> i) & 1) {
                        var byteIdx = bitPos >> 3;
                        var shift = 7 - (bitPos & 7);
                        out[byteIdx] |= 1 << shift;
                    }
                    bitPos++;
                }
            },
            toBytes: function () {
                return out;
            }
        };
    }

    /**
     * @param {string} fileName
     * @param {ArrayBuffer|Uint8Array} arrayBuffer
     */
    function MP3Stego(fileName, arrayBuffer) {
        if (!Parser) {
            throw new Error("MP3Parser module must be loaded before MP3Stego.");
        }
        this.fileName = fileName;
        this._sourceBytes = arrayBuffer instanceof Uint8Array
            ? new Uint8Array(arrayBuffer)
            : new Uint8Array(arrayBuffer.slice(0));
        this._outputBytes = null;
        this._parser = new Parser(this._sourceBytes);
    }

    MP3Stego.HEADER_BYTES = HEADER_BYTES;
    MP3Stego.HEADER_FRAMES = HEADER_FRAMES;
    MP3Stego.FLAG_ENCRYPTED = FLAG_ENCRYPTED;
    MP3Stego.FLAG_COMPRESSED = FLAG_COMPRESSED;
    MP3Stego.FLAG_STEALTH = FLAG_STEALTH;
    MP3Stego.FLAG_FILE = FLAG_FILE;
    MP3Stego.FLAG_SCATTERED = FLAG_SCATTERED;
    MP3Stego.ID3_MAX_PAYLOAD = ID3_MAX_PAYLOAD;
    MP3Stego.EOF_MAX_PAYLOAD = EOF_MAX_PAYLOAD;
    MP3Stego.INTER_FRAME_MAX_PAYLOAD = INTER_FRAME_MAX_PAYLOAD;
    MP3Stego.buildFlags = buildFlags;
    MP3Stego.computeScatterOrder = computeScatterOrder;

    MP3Stego.prototype.getMetadata = function () {
        return this._parser.getMetadata();
    };

    /**
     * Build the exact 13-byte header context used to seed keyed frame scattering.
     */
    MP3Stego.prototype.getScatterContext = function (payloadBytes, options) {
        var bytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
        return buildHeaderBytes(bytes.length, crc32(bytes), buildFlags(options || {}));
    };

    MP3Stego.prototype._readFrameHeaderInfo = function () {
        if (this._parser.getFrameCount() < HEADER_FRAMES) {
            return null;
        }
        var header = new Uint8Array(HEADER_BYTES);
        var frameIdx = 0;
        for (var i = 0; i < HEADER_BYTES; i++) {
            var byte = 0;
            for (var b = 0; b < 8; b++) {
                byte = (byte << 1) | readPrivateBit(this._parser, frameIdx++);
            }
            header[i] = byte;
        }

        var parsed = parseHeaderBytes(header);
        if (!parsed) return null;

        var bitsPerFrame = parsed.stealth ? 1 : 5;
        var maxBytes = this.getCapacityBytes(parsed.stealth);
        if (parsed.length > maxBytes) {
            return null;
        }
        parsed.bitsPerFrame = bitsPerFrame;
        parsed.storage = "frame-header";
        return parsed;
    };

    MP3Stego.prototype.getEmbeddedInfo = function () {
        // Check container/trailer/inter-frame modes before frame-header bits.
        var priv = findId3Priv(this._sourceBytes);
        if (priv) {
            priv.info.storage = "id3-priv";
            priv.info.bitsPerFrame = 0;
            return priv.info;
        }
        var eof = findEofTrailer(this._sourceBytes, this._parser.getAudioEnd());
        if (eof) {
            eof.info.storage = "eof-append";
            eof.info.bitsPerFrame = 0;
            return eof.info;
        }
        var inter = findInterFramePayload(this._sourceBytes, this._parser);
        if (inter) {
            inter.info.storage = "inter-frame";
            inter.info.bitsPerFrame = 0;
            return inter.info;
        }
        return this._readFrameHeaderInfo();
    };

    MP3Stego.prototype.isModified = function () {
        return this.getEmbeddedInfo() !== null;
    };

    /**
     * Maximum payload bytes for Inter-Frame mode on this MP3.
     * Ensures every inter-frame gap stays well under the 4096 B resync limit.
     * @returns {number}
     */
    MP3Stego.prototype.getInterFrameCapacityBytes = function () {
        // Skip gap 0 so frames 0 and 1 stay contiguous for reliable decoder sync.
        var usableGaps = this._parser.getFrameCount() - 2;
        if (usableGaps < 1) return 0;
        var maxChars = usableGaps * INTER_FRAME_MAX_CHUNKS_PER_GAP * INTER_FRAME_CHUNK_CHARS;
        var maxDecoded = Math.floor((maxChars * 3) / 4) - HEADER_BYTES - 2;
        return Math.max(0, Math.min(INTER_FRAME_MAX_PAYLOAD, maxDecoded));
    };

    /**
     * Raw payload capacity in bytes for frame-header modes (before encryption overhead).
     * @param {boolean} [stealth=false]
     * @returns {number}
     */
    MP3Stego.prototype.getCapacityBytes = function (stealth) {
        var payloadFrames = this._parser.getFrameCount() - HEADER_FRAMES;
        if (payloadFrames <= 0) return 0;
        var bitsPerFrame = stealth ? 1 : 5;
        return Math.floor((payloadFrames * bitsPerFrame) / 8);
    };

    /**
     * Embed payload inside an ID3v2 PRIV frame (high capacity, zero audio modification).
     * Appends into an existing simple ID3v2.3/v2.4 tag when possible to preserve metadata.
     */
    MP3Stego.prototype._embedId3Priv = function (bytes, headerBytes) {
        if (bytes.length > ID3_MAX_PAYLOAD) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds ID3v2 PRIV safety limit (" +
                ID3_MAX_PAYLOAD + " bytes)."
            );
        }

        var src = this._sourceBytes;
        var hasSimpleId3 =
            src.length >= 10 &&
            src[0] === 0x49 && src[1] === 0x44 && src[2] === 0x33 &&
            (src[3] === 3 || src[3] === 4) &&
            src[5] === 0x00; // No unsync, extended header, or footer

        if (hasSimpleId3) {
            var ver = src[3];
            var existingSize = synchsafeToInt(src, 6);
            var existingEnd = 10 + existingSize;
            if (existingEnd <= src.length) {
                var privFrame = buildPrivFrame(ver, headerBytes, bytes);
                var newTagSize = existingSize + privFrame.length;
                var out = new Uint8Array(10 + newTagSize + (src.length - existingEnd));
                out.set(src.subarray(0, 10), 0);
                out.set(intToSynchsafe(newTagSize), 6);
                out.set(src.subarray(10, existingEnd), 10);
                out.set(privFrame, existingEnd);
                out.set(src.subarray(existingEnd), existingEnd + privFrame.length);
                this._outputBytes = out;
                return;
            }
        }

        // Prepend a clean minimal ID3v2.4 tag containing the PRIV frame.
        var freshPriv = buildPrivFrame(4, headerBytes, bytes);
        var wrapped = new Uint8Array(10 + freshPriv.length + src.length);
        wrapped[0] = 0x49; wrapped[1] = 0x44; wrapped[2] = 0x33; // "ID3"
        wrapped[3] = 0x04; wrapped[4] = 0x00; wrapped[5] = 0x00; // v2.4, no flags
        wrapped.set(intToSynchsafe(freshPriv.length), 6);
        wrapped.set(freshPriv, 10);
        wrapped.set(src, 10 + freshPriv.length);
        this._outputBytes = wrapped;
    };

    /**
     * Append [payload | 13-byte 'CHM1' header] right after the last MP3 frame,
     * preserving any trailing ID3v1 TAG at the very end of the file.
     */
    MP3Stego.prototype._embedEofAppend = function (bytes, headerBytes) {
        if (bytes.length > EOF_MAX_PAYLOAD) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds EOF Append safety limit (" +
                EOF_MAX_PAYLOAD + " bytes)."
            );
        }
        var src = this._sourceBytes;
        var audioEnd = this._parser.getAudioEnd();
        var tail = src.subarray(audioEnd); // ID3v1 TAG (128 B) if present, else empty
        var out = new Uint8Array(audioEnd + bytes.length + headerBytes.length + tail.length);
        out.set(src.subarray(0, audioEnd), 0);
        out.set(bytes, audioEnd);
        out.set(headerBytes, audioEnd + bytes.length);
        out.set(tail, audioEnd + bytes.length + headerBytes.length);
        this._outputBytes = out;
    };

    /**
     * Distribute [header | payload] as sync-safe Base64 chunks ("\0CH1" + len + b64)
     * evenly across inter-frame gaps. Zero 0xFF syncwords and zero audio header edits.
     */
    MP3Stego.prototype._embedInterFrame = function (bytes, headerBytes) {
        var maxCap = this.getInterFrameCapacityBytes();
        if (bytes.length > maxCap) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds Inter-Frame capacity (" +
                maxCap + " bytes) for this MP3."
            );
        }
        var frameCount = this._parser.getFrameCount();
        var usableGaps = frameCount - 2;
        if (usableGaps < 1) {
            throw new Error("MP3 file needs at least 3 valid frames for Inter-Frame mode.");
        }

        var combined = new Uint8Array(headerBytes.length + bytes.length);
        combined.set(headerBytes, 0);
        combined.set(bytes, headerBytes.length);
        var b64 = encodeBase64Bytes(combined);

        var chunkCount = Math.ceil(b64.length / INTER_FRAME_CHUNK_CHARS);
        // Distribute evenly across gaps [1 .. frameCount - 2], keeping frames 0 & 1 contiguous.
        var chunksByGap = [];
        for (var c = 0; c < chunkCount; c++) {
            var str = b64.slice(c * INTER_FRAME_CHUNK_CHARS, (c + 1) * INTER_FRAME_CHUNK_CHARS);
            var gapIdx = 1 + Math.floor((c * usableGaps) / chunkCount);
            if (!chunksByGap[gapIdx]) chunksByGap[gapIdx] = [];
            chunksByGap[gapIdx].push(str);
        }

        var extraBytes = chunkCount * 5 + b64.length;
        var src = this._sourceBytes;
        var out = new Uint8Array(src.length + extraBytes);
        var readPos = 0;
        var writePos = 0;

        for (var i = 1; i < frameCount - 1; i++) {
            if (!chunksByGap[i]) continue;
            var cur = this._parser.getFrameBounds(i);
            var insertAt = cur.offset + cur.length;
            out.set(src.subarray(readPos, insertAt), writePos);
            writePos += insertAt - readPos;
            readPos = insertAt;

            var list = chunksByGap[i];
            for (var j = 0; j < list.length; j++) {
                var chunkStr = list[j];
                out.set(INTER_FRAME_MARKER, writePos);
                writePos += 4;
                out[writePos++] = chunkStr.length & 0x7F;
                for (var k = 0; k < chunkStr.length; k++) {
                    out[writePos++] = chunkStr.charCodeAt(k);
                }
            }
        }
        out.set(src.subarray(readPos), writePos);
        this._outputBytes = out;
    };

    /**
     * Embed raw payload bytes using frame-header or ID3v2 PRIV storage.
     * @param {Uint8Array} payloadBytes
     * @param {{
     *   storage?: "frame-header"|"id3-priv",
     *   encrypted?: boolean,
     *   compressed?: boolean,
     *   stealth?: boolean,
     *   isFile?: boolean,
     *   scattered?: boolean,
     *   scatterSeed?: Uint8Array
     * }} [options]
     */
    MP3Stego.prototype.embed = function (payloadBytes, options) {
        options = options || {};
        var allowed = { "frame-header": 1, "id3-priv": 1, "eof-append": 1, "inter-frame": 1 };
        var storage = allowed[options.storage] ? options.storage : "frame-header";
        var bytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
        var stealth = Boolean(options.stealth);
        var scattered = storage === "frame-header" && Boolean(options.scattered);

        var flags = buildFlags({
            encrypted: options.encrypted,
            compressed: options.compressed,
            stealth: storage === "frame-header" && stealth,
            isFile: options.isFile,
            scattered: scattered
        });
        var headerBytes = buildHeaderBytes(bytes.length, crc32(bytes), flags);

        if (storage === "id3-priv") {
            this._embedId3Priv(bytes, headerBytes);
            return;
        }
        if (storage === "eof-append") {
            this._embedEofAppend(bytes, headerBytes);
            return;
        }
        if (storage === "inter-frame") {
            this._embedInterFrame(bytes, headerBytes);
            return;
        }

        if (this._parser.getFrameCount() < HEADER_FRAMES) {
            throw new Error("MP3 file is too short to hold the Chameleon header.");
        }

        var capacity = this.getCapacityBytes(stealth);
        if (bytes.length > capacity) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds MP3 capacity (" + capacity + " bytes)."
            );
        }

        if (scattered && (!options.scatterSeed || options.scatterSeed.length < 4)) {
            throw new Error("A scatter seed is required when keyed frame scattering is enabled.");
        }

        // Write header strictly in private bit across first 104 frames.
        var frameIdx = 0;
        for (var i = 0; i < HEADER_BYTES; i++) {
            for (var b = 7; b >= 0; b--) {
                writePrivateBit(this._parser, frameIdx++, (headerBytes[i] >> b) & 1);
            }
        }

        var bitsPerFrame = stealth ? 1 : 5;
        var framesNeeded = Math.ceil((bytes.length * 8) / bitsPerFrame);
        var availablePayloadFrames = this._parser.getFrameCount() - HEADER_FRAMES;
        var order = scattered ? computeScatterOrder(availablePayloadFrames, options.scatterSeed) : null;
        var reader = bytesToBitReader(bytes);

        for (var f = 0; f < framesNeeded; f++) {
            var targetFrame = HEADER_FRAMES + (order ? order[f] : f);
            var chunk = reader.read(bitsPerFrame);
            if (stealth) {
                writePrivateBit(this._parser, targetFrame, chunk);
            } else {
                writeFiveBits(this._parser, targetFrame, chunk);
            }
        }
        this._outputBytes = null;
    };

    /**
     * Extract payload bytes and verify CRC-32 integrity.
     * @param {{scatterSeed?: Uint8Array}} [options]
     * @returns {{bytes: Uint8Array, storage: string, encrypted: boolean, compressed: boolean, stealth: boolean, isFile: boolean, scattered: boolean}}
     */
    MP3Stego.prototype.extract = function (options) {
        options = options || {};
        var priv = findId3Priv(this._sourceBytes);
        if (priv) {
            var privBytes = this._sourceBytes.slice(priv.payloadStart, priv.payloadEnd);
            if (crc32(privBytes) !== priv.info.crc32) {
                throw new Error("Hidden ID3v2 payload integrity check failed (CRC-32 mismatch).");
            }
            return {
                bytes: privBytes,
                storage: "id3-priv",
                encrypted: priv.info.encrypted,
                compressed: priv.info.compressed,
                stealth: false,
                isFile: priv.info.isFile,
                scattered: false
            };
        }

        var eof = findEofTrailer(this._sourceBytes, this._parser.getAudioEnd());
        if (eof) {
            var eofBytes = this._sourceBytes.slice(eof.payloadStart, eof.payloadEnd);
            if (crc32(eofBytes) !== eof.info.crc32) {
                throw new Error("Hidden EOF Append payload integrity check failed (CRC-32 mismatch).");
            }
            return {
                bytes: eofBytes,
                storage: "eof-append",
                encrypted: eof.info.encrypted,
                compressed: eof.info.compressed,
                stealth: false,
                isFile: eof.info.isFile,
                scattered: false
            };
        }

        var inter = findInterFramePayload(this._sourceBytes, this._parser);
        if (inter) {
            if (crc32(inter.payload) !== inter.info.crc32) {
                throw new Error("Hidden Inter-Frame payload integrity check failed (CRC-32 mismatch).");
            }
            return {
                bytes: inter.payload,
                storage: "inter-frame",
                encrypted: inter.info.encrypted,
                compressed: inter.info.compressed,
                stealth: false,
                isFile: inter.info.isFile,
                scattered: false
            };
        }

        var info = this._readFrameHeaderInfo();
        if (!info) {
            throw new Error("No valid Project Chameleon hidden payload found in this MP3.");
        }

        if (info.scattered && (!options.scatterSeed || options.scatterSeed.length < 4)) {
            throw new Error("Password is required to unscatter this payload.");
        }

        var framesNeeded = Math.ceil((info.length * 8) / info.bitsPerFrame);
        var availablePayloadFrames = this._parser.getFrameCount() - HEADER_FRAMES;
        var order = info.scattered ? computeScatterOrder(availablePayloadFrames, options.scatterSeed) : null;
        var writer = createBitWriter(info.length);

        for (var f = 0; f < framesNeeded; f++) {
            var targetFrame = HEADER_FRAMES + (order ? order[f] : f);
            var chunk = info.stealth
                ? readPrivateBit(this._parser, targetFrame)
                : readFiveBits(this._parser, targetFrame);
            writer.write(chunk, info.bitsPerFrame);
        }

        var bytes = writer.toBytes();
        if (crc32(bytes) !== info.crc32) {
            throw new Error(
                info.scattered
                    ? "Integrity check failed (CRC-32 mismatch). Wrong password or corrupted file."
                    : "Hidden payload integrity check failed (CRC-32 mismatch). File may be corrupted."
            );
        }

        return {
            bytes: bytes,
            storage: "frame-header",
            encrypted: info.encrypted,
            compressed: info.compressed,
            stealth: info.stealth,
            isFile: info.isFile,
            scattered: info.scattered
        };
    };

    MP3Stego.prototype.getRaw = function () {
        return this._outputBytes || this._parser.getRaw();
    };

    MP3Stego.prototype.toBlob = function () {
        return new Blob([this.getRaw()], { type: "audio/mpeg" });
    };

    MP3Stego.prototype.getOutputFileName = function () {
        var idx = this.fileName.lastIndexOf(".");
        if (idx === -1) return this.fileName + "-stego.mp3";
        return this.fileName.slice(0, idx) + "-stego.mp3";
    };

    root.MP3Stego = MP3Stego;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = MP3Stego;
    }
})(typeof window !== "undefined" ? window : globalThis);
