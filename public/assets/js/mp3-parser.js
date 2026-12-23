/**
 * Project Chameleon — Hardened MP3 Layer III Frame Parser.
 *
 * Supports MPEG-1, MPEG-2, and MPEG-2.5 Layer III frames.
 * Safely skips ID3v2 (including stacked tags & v2.4 footers) and ID3v1 tags,
 * validates frame syncwords/bitrates/sample rates, and indexes frame offsets
 * once to prevent infinite loops and enable O(1) header reads/writes.
 */
(function (root) {
    "use strict";

    // Bitrate tables in kbps indexed by MPEG version key and header nibble.
    var BITRATE_TABLES = {
        "1": [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0],
        "2": [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0]
    };

    // Sample rates in Hz indexed by MPEG version key.
    var SAMPLE_RATE_TABLES = {
        "1": [44100, 48000, 32000, 0],
        "2": [22050, 24000, 16000, 0],
        "2.5": [11025, 12000, 8000, 0]
    };

    var VERSION_MAP = {
        3: "1",
        2: "2",
        0: "2.5"
    };

    var MIN_FRAME_SIZE = 24;

    function synchsafeToInt(bytes, offset) {
        return (
            ((bytes[offset] & 0x7F) << 21) |
            ((bytes[offset + 1] & 0x7F) << 14) |
            ((bytes[offset + 2] & 0x7F) << 7) |
            (bytes[offset + 3] & 0x7F)
        );
    }

    function readAscii(bytes, start, length) {
        var out = "";
        for (var i = 0; i < length; i++) {
            out += String.fromCharCode(bytes[start + i]);
        }
        return out;
    }

    function parseFrameHeader(buffer, pos, end) {
        if (pos < 0 || pos + 4 > end) return null;

        var b0 = buffer[pos];
        var b1 = buffer[pos + 1];
        if (b0 !== 0xFF || (b1 & 0xE0) !== 0xE0) return null;

        var versionBits = (b1 >> 3) & 0x03;
        var version = VERSION_MAP[versionBits];
        if (!version) return null; // Reserved version

        var layerBits = (b1 >> 1) & 0x03;
        if (layerBits !== 1) return null; // Only Layer III (MP3)

        var b2 = buffer[pos + 2];
        var bitrateIdx = (b2 >> 4) & 0x0F;
        var srateIdx = (b2 >> 2) & 0x03;
        var padding = (b2 >> 1) & 0x01;

        var bitrateTable = version === "1" ? BITRATE_TABLES["1"] : BITRATE_TABLES["2"];
        var bitrateKbps = bitrateTable[bitrateIdx];
        var sampleRate = SAMPLE_RATE_TABLES[version][srateIdx];
        if (bitrateKbps === 0 || sampleRate === 0) return null;

        var coef = version === "1" ? 144 : 72;
        var frameLength = Math.floor((coef * bitrateKbps * 1000) / sampleRate) + padding;
        if (frameLength < MIN_FRAME_SIZE || pos + frameLength > end) return null;

        return {
            version: version,
            bitrateKbps: bitrateKbps,
            sampleRate: sampleRate,
            samplesPerFrame: version === "1" ? 1152 : 576,
            frameLength: frameLength
        };
    }

    /**
     * @param {ArrayBuffer|Uint8Array} input
     */
    function MP3Parser(input) {
        if (input instanceof Uint8Array) {
            this._buffer = new Uint8Array(input); // defensive copy
        } else if (input instanceof ArrayBuffer) {
            this._buffer = new Uint8Array(input.slice(0));
        } else {
            throw new TypeError("MP3Parser expects an ArrayBuffer or Uint8Array.");
        }

        this._start = 0;
        this._end = this._buffer.byteLength;
        this._frames = [];
        this._frameLengths = [];
        this._hasId3v1 = false;
        this._durationSeconds = 0;
        this._sampleRate = 0;
        this._version = null;

        this._skipTags();
        this._indexFrames();
    }

    MP3Parser.prototype._skipTags = function () {
        var buf = this._buffer;
        var pos = 0;
        var end = this._end;

        // Skip one or more leading ID3v2 tags safely
        while (pos + 10 <= end && readAscii(buf, pos, 3) === "ID3") {
            var flags = buf[pos + 5];
            var tagSize = synchsafeToInt(buf, pos + 6);
            var footerSize = (flags & 0x10) !== 0 ? 10 : 0;
            var nextPos = pos + 10 + tagSize + footerSize;
            if (nextPos <= pos || nextPos > end) break;
            pos = nextPos;
        }
        this._start = pos;

        // Skip trailing ID3v1 tag if present
        if (end - pos >= 128 && readAscii(buf, end - 128, 3) === "TAG") {
            this._end = end - 128;
            this._hasId3v1 = true;
        }
    };

    MP3Parser.prototype._indexFrames = function () {
        var buf = this._buffer;
        var pos = this._start;
        var end = this._end;
        var frames = [];
        var frameLengths = [];
        var duration = 0;
        var firstInfo = null;

        // Locate the first syncable pair of consecutive valid frames to avoid false syncs.
        while (pos + 4 <= end) {
            var candidate = parseFrameHeader(buf, pos, end);
            if (candidate) {
                var nextPos = pos + candidate.frameLength;
                if (nextPos === end || parseFrameHeader(buf, nextPos, end)) {
                    firstInfo = candidate;
                    break;
                }
            }
            pos++;
        }

        if (!firstInfo) {
            throw new Error("No valid MP3 Layer III audio frames found.");
        }

        while (pos + 4 <= end) {
            var info = parseFrameHeader(buf, pos, end);
            if (!info) {
                // Attempt quick resync if there is minor padding between frames.
                var resynced = false;
                var limit = Math.min(end - 4, pos + 4096);
                for (var s = pos + 1; s <= limit; s++) {
                    var check = parseFrameHeader(buf, s, end);
                    if (check && (s + check.frameLength === end || parseFrameHeader(buf, s + check.frameLength, end))) {
                        pos = s;
                        info = check;
                        resynced = true;
                        break;
                    }
                }
                if (!resynced) break;
            }
            frames.push(pos);
            frameLengths.push(info.frameLength);
            duration += info.samplesPerFrame / info.sampleRate;
            pos += info.frameLength;
        }

        this._frames = frames;
        this._frameLengths = frameLengths;
        this._durationSeconds = duration;
        this._sampleRate = firstInfo.sampleRate;
        this._version = firstInfo.version;
    };

    MP3Parser.prototype.getFrameCount = function () {
        return this._frames.length;
    };

    MP3Parser.prototype.getFrameBounds = function (frameIndex) {
        var offset = this._frames[frameIndex];
        if (offset === undefined) {
            throw new RangeError("Frame index out of bounds: " + frameIndex);
        }
        return { offset: offset, length: this._frameLengths[frameIndex] };
    };

    MP3Parser.prototype.getAudioEnd = function () {
        return this._end;
    };

    MP3Parser.prototype.hasId3v1 = function () {
        return this._hasId3v1;
    };

    MP3Parser.prototype.getMetadata = function () {
        return {
            frameCount: this._frames.length,
            durationSeconds: this._durationSeconds,
            sampleRate: this._sampleRate,
            mpegVersion: this._version,
            byteLength: this._buffer.byteLength
        };
    };

    MP3Parser.prototype.getHeaderBytes = function (frameIndex) {
        var offset = this._frames[frameIndex];
        if (offset === undefined) {
            throw new RangeError("Frame index out of bounds: " + frameIndex);
        }
        return [this._buffer[offset + 2], this._buffer[offset + 3]];
    };

    MP3Parser.prototype.setHeaderBytes = function (frameIndex, b2, b3) {
        var offset = this._frames[frameIndex];
        if (offset === undefined) {
            throw new RangeError("Frame index out of bounds: " + frameIndex);
        }
        this._buffer[offset + 2] = b2 & 0xFF;
        this._buffer[offset + 3] = b3 & 0xFF;
    };

    MP3Parser.prototype.getRaw = function () {
        return this._buffer;
    };

    root.MP3Parser = MP3Parser;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = MP3Parser;
    }
})(typeof window !== "undefined" ? window : globalThis);
