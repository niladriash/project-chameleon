/**
 * Project Chameleon — Hardened MP3 Steganography Engine.
 * Orchestrates frame-header bit packing (with optional keyed scattering)
 * and delegates container/trailer/inter-frame backends to ChameleonBackends.
 *
 * Auto-detect order: id3-priv → eof-append → inter-frame → frame-header.
 */
(function (root) {
    "use strict";

    var Parser = root.MP3Parser || (typeof require === "function" ? require("./mp3-parser.js") : null);
    var Header = root.ChameleonHeader || (typeof require === "function" ? require("./stego-header.js") : null);
    var Backends = root.ChameleonBackends || (typeof require === "function" ? require("./stego-backends.js") : null);

    var HEADER_BYTES = Header ? Header.HEADER_BYTES : 13;
    var HEADER_FRAMES = Header ? Header.HEADER_FRAMES : 104;

    /**
     * Deterministic seeded PRNG (mulberry32) initialized from a 16-byte SHA-256 slice.
     */
    function createSeededRng(seedBytes) {
        if (!seedBytes || seedBytes.length < 4) {
            throw new Error("Scatter seed must be at least 4 bytes.");
        }
        var a = Header.readUint32BE(seedBytes, 0) ^ (seedBytes.length >= 8 ? Header.readUint32BE(seedBytes, 4) : 0);
        var b = seedBytes.length >= 12 ? Header.readUint32BE(seedBytes, 8) : 0x9E3779B9;
        var c = seedBytes.length >= 16 ? Header.readUint32BE(seedBytes, 12) : 0x85EBCA6B;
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
     * Deterministic Fisher-Yates permutation of [0 .. count - 1].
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
        parser.setHeaderBytes(frameIdx, (h[0] & 0xFE) | (bit & 0x01), h[1]);
    }

    function readPrivateBit(parser, frameIdx) {
        return parser.getHeaderBytes(frameIdx)[0] & 0x01;
    }

    function writeFiveBits(parser, frameIdx, value) {
        var h = parser.getHeaderBytes(frameIdx);
        parser.setHeaderBytes(
            frameIdx,
            (h[0] & 0xFE) | ((value >> 4) & 0x01),
            (h[1] & 0xF0) | (value & 0x0F)
        );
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
                        val |= (bytes[bitPos >> 3] >> (7 - (bitPos & 7))) & 1;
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
                        out[bitPos >> 3] |= 1 << (7 - (bitPos & 7));
                    }
                    bitPos++;
                }
            },
            toBytes: function () {
                return out;
            }
        };
    }

    function makeExtractResult(bytes, storage, info) {
        return {
            bytes: bytes,
            storage: storage,
            encrypted: info.encrypted,
            compressed: info.compressed,
            stealth: storage === "frame-header" && info.stealth,
            isFile: info.isFile,
            scattered: storage === "frame-header" && info.scattered
        };
    }

    /**
     * @param {string} fileName
     * @param {ArrayBuffer|Uint8Array} arrayBuffer
     */
    function MP3Stego(fileName, arrayBuffer) {
        if (!Parser) throw new Error("MP3Parser module must be loaded before MP3Stego.");
        if (!Header) throw new Error("ChameleonHeader module must be loaded before MP3Stego.");
        if (!Backends) throw new Error("ChameleonBackends module must be loaded before MP3Stego.");
        this.fileName = fileName;
        this._sourceBytes = arrayBuffer instanceof Uint8Array
            ? new Uint8Array(arrayBuffer)
            : new Uint8Array(arrayBuffer.slice(0));
        this._outputBytes = null;
        this._parser = new Parser(this._sourceBytes);
    }

    MP3Stego.HEADER_BYTES = HEADER_BYTES;
    MP3Stego.HEADER_FRAMES = HEADER_FRAMES;
    MP3Stego.FLAG_ENCRYPTED = Header.FLAG_ENCRYPTED;
    MP3Stego.FLAG_COMPRESSED = Header.FLAG_COMPRESSED;
    MP3Stego.FLAG_STEALTH = Header.FLAG_STEALTH;
    MP3Stego.FLAG_FILE = Header.FLAG_FILE;
    MP3Stego.FLAG_SCATTERED = Header.FLAG_SCATTERED;
    MP3Stego.ID3_MAX_PAYLOAD = Backends.ID3_MAX_PAYLOAD;
    MP3Stego.EOF_MAX_PAYLOAD = Backends.EOF_MAX_PAYLOAD;
    MP3Stego.INTER_FRAME_MAX_PAYLOAD = Backends.INTER_FRAME_MAX_PAYLOAD;
    MP3Stego.buildFlags = Header.buildFlags;
    MP3Stego.computeScatterOrder = computeScatterOrder;

    MP3Stego.prototype.getMetadata = function () {
        return this._parser.getMetadata();
    };

    MP3Stego.prototype.getScatterContext = function (payloadBytes, options) {
        var bytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
        return Header.buildHeaderBytes(bytes.length, Header.crc32(bytes), Header.buildFlags(options));
    };

    MP3Stego.prototype._readFrameHeaderInfo = function () {
        if (this._parser.getFrameCount() < HEADER_FRAMES) return null;
        var header = new Uint8Array(HEADER_BYTES);
        var frameIdx = 0;
        for (var i = 0; i < HEADER_BYTES; i++) {
            var byte = 0;
            for (var b = 0; b < 8; b++) {
                byte = (byte << 1) | readPrivateBit(this._parser, frameIdx++);
            }
            header[i] = byte;
        }
        var parsed = Header.parseHeaderBytes(header);
        if (!parsed) return null;
        if (parsed.length > this.getCapacityBytes(parsed.stealth)) return null;
        parsed.bitsPerFrame = parsed.stealth ? 1 : 5;
        parsed.storage = "frame-header";
        return parsed;
    };

    MP3Stego.prototype.getEmbeddedInfo = function () {
        var priv = Backends.findId3Priv(this._sourceBytes);
        if (priv) {
            priv.info.storage = "id3-priv";
            priv.info.bitsPerFrame = 0;
            return priv.info;
        }
        var eof = Backends.findEofTrailer(this._sourceBytes, this._parser.getAudioEnd());
        if (eof) {
            eof.info.storage = "eof-append";
            eof.info.bitsPerFrame = 0;
            return eof.info;
        }
        var inter = Backends.findInterFramePayload(this._sourceBytes, this._parser);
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

    MP3Stego.prototype.getInterFrameCapacityBytes = function () {
        return Backends.getInterFrameCapacityBytes(this._parser.getFrameCount());
    };

    MP3Stego.prototype.getCapacityBytes = function (stealth) {
        var payloadFrames = this._parser.getFrameCount() - HEADER_FRAMES;
        if (payloadFrames <= 0) return 0;
        return Math.floor((payloadFrames * (stealth ? 1 : 5)) / 8);
    };

    MP3Stego.prototype.embed = function (payloadBytes, options) {
        options = options || {};
        var allowed = { "frame-header": 1, "id3-priv": 1, "eof-append": 1, "inter-frame": 1 };
        var storage = allowed[options.storage] ? options.storage : "frame-header";
        var bytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
        var stealth = Boolean(options.stealth);
        var scattered = storage === "frame-header" && Boolean(options.scattered);

        var flags = Header.buildFlags({
            encrypted: options.encrypted,
            compressed: options.compressed,
            stealth: storage === "frame-header" && stealth,
            isFile: options.isFile,
            scattered: scattered
        });
        var headerBytes = Header.buildHeaderBytes(bytes.length, Header.crc32(bytes), flags);

        if (storage === "id3-priv") {
            this._outputBytes = Backends.embedId3Priv(this._sourceBytes, bytes, headerBytes);
            return;
        }
        if (storage === "eof-append") {
            this._outputBytes = Backends.embedEofAppend(this._sourceBytes, this._parser.getAudioEnd(), bytes, headerBytes);
            return;
        }
        if (storage === "inter-frame") {
            this._outputBytes = Backends.embedInterFrame(this._sourceBytes, this._parser, bytes, headerBytes);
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

        var frameIdx = 0;
        for (var i = 0; i < HEADER_BYTES; i++) {
            for (var b = 7; b >= 0; b--) {
                writePrivateBit(this._parser, frameIdx++, (headerBytes[i] >> b) & 1);
            }
        }

        var bitsPerFrame = stealth ? 1 : 5;
        var framesNeeded = Math.ceil((bytes.length * 8) / bitsPerFrame);
        var order = scattered
            ? computeScatterOrder(this._parser.getFrameCount() - HEADER_FRAMES, options.scatterSeed)
            : null;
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

    MP3Stego.prototype.extract = function (options) {
        options = options || {};
        var priv = Backends.findId3Priv(this._sourceBytes);
        if (priv) {
            var privBytes = this._sourceBytes.slice(priv.payloadStart, priv.payloadEnd);
            if (Header.crc32(privBytes) !== priv.info.crc32) {
                throw new Error("Hidden ID3v2 payload integrity check failed (CRC-32 mismatch).");
            }
            return makeExtractResult(privBytes, "id3-priv", priv.info);
        }

        var eof = Backends.findEofTrailer(this._sourceBytes, this._parser.getAudioEnd());
        if (eof) {
            var eofBytes = this._sourceBytes.slice(eof.payloadStart, eof.payloadEnd);
            if (Header.crc32(eofBytes) !== eof.info.crc32) {
                throw new Error("Hidden EOF Append payload integrity check failed (CRC-32 mismatch).");
            }
            return makeExtractResult(eofBytes, "eof-append", eof.info);
        }

        var inter = Backends.findInterFramePayload(this._sourceBytes, this._parser);
        if (inter) {
            if (Header.crc32(inter.payload) !== inter.info.crc32) {
                throw new Error("Hidden Inter-Frame payload integrity check failed (CRC-32 mismatch).");
            }
            return makeExtractResult(inter.payload, "inter-frame", inter.info);
        }

        var info = this._readFrameHeaderInfo();
        if (!info) {
            throw new Error("No valid Project Chameleon hidden payload found in this MP3.");
        }
        if (info.scattered && (!options.scatterSeed || options.scatterSeed.length < 4)) {
            throw new Error("Password is required to unscatter this payload.");
        }

        var framesNeeded = Math.ceil((info.length * 8) / info.bitsPerFrame);
        var order = info.scattered
            ? computeScatterOrder(this._parser.getFrameCount() - HEADER_FRAMES, options.scatterSeed)
            : null;
        var writer = createBitWriter(info.length);

        for (var f = 0; f < framesNeeded; f++) {
            var targetFrame = HEADER_FRAMES + (order ? order[f] : f);
            var chunk = info.stealth
                ? readPrivateBit(this._parser, targetFrame)
                : readFiveBits(this._parser, targetFrame);
            writer.write(chunk, info.bitsPerFrame);
        }

        var bytes = writer.toBytes();
        if (Header.crc32(bytes) !== info.crc32) {
            throw new Error(
                info.scattered
                    ? "Integrity check failed (CRC-32 mismatch). Wrong password or corrupted file."
                    : "Hidden payload integrity check failed (CRC-32 mismatch). File may be corrupted."
            );
        }
        return makeExtractResult(bytes, "frame-header", info);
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
