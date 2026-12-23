/**
 * Project Chameleon — Shared CHM1 binary header, flags, CRC-32, and byte helpers.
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

    function matchesBytes(buf, offset, pattern) {
        if (offset < 0 || offset + pattern.length > buf.length) return false;
        for (var i = 0; i < pattern.length; i++) {
            if (buf[offset + i] !== pattern[i]) return false;
        }
        return true;
    }

    function buildFlags(options) {
        options = options || {};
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

    var api = {
        MAGIC: MAGIC,
        HEADER_BYTES: HEADER_BYTES,
        HEADER_FRAMES: HEADER_FRAMES,
        FLAG_ENCRYPTED: FLAG_ENCRYPTED,
        FLAG_COMPRESSED: FLAG_COMPRESSED,
        FLAG_STEALTH: FLAG_STEALTH,
        FLAG_FILE: FLAG_FILE,
        FLAG_SCATTERED: FLAG_SCATTERED,
        crc32: crc32,
        writeUint32BE: writeUint32BE,
        readUint32BE: readUint32BE,
        intToSynchsafe: intToSynchsafe,
        synchsafeToInt: synchsafeToInt,
        matchesBytes: matchesBytes,
        buildFlags: buildFlags,
        buildHeaderBytes: buildHeaderBytes,
        parseHeaderBytes: parseHeaderBytes
    };

    root.ChameleonHeader = api;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    }
})(typeof window !== "undefined" ? window : globalThis);
