/**
 * Project Chameleon — Compression & File Envelope Codec.
 *
 * 1. Compression: uses native CompressionStream('deflate-raw') /
 *    DecompressionStream('deflate-raw') when available. Only compresses
 *    when the result is strictly smaller than the input.
 * 2. Binary File Envelope (used when FLAG_FILE is set):
 *      [0..1]   fileName length in bytes (uint16 big-endian)
 *      [2..N]   fileName (UTF-8)
 *      [N+1]    mimeType length in bytes (uint8)
 *      [N+2..M] mimeType (UTF-8, defaults to "application/octet-stream")
 *      [M+1..]  raw file bytes
 */
(function (root) {
    "use strict";

    var encoder = new TextEncoder();
    var decoder = new TextDecoder("utf-8", { fatal: false });
    var DEFAULT_MIME = "application/octet-stream";

    function supportsCompression() {
        return (
            typeof CompressionStream === "function" &&
            typeof DecompressionStream === "function"
        );
    }

    async function pipeStream(bytes, stream) {
        var writer = stream.writable.getWriter();
        writer.write(bytes);
        writer.close();

        var reader = stream.readable.getReader();
        var chunks = [];
        var total = 0;
        while (true) {
            var res = await reader.read();
            if (res.done) break;
            chunks.push(res.value);
            total += res.value.byteLength;
        }
        var out = new Uint8Array(total);
        var offset = 0;
        for (var i = 0; i < chunks.length; i++) {
            out.set(chunks[i], offset);
            offset += chunks[i].byteLength;
        }
        return out;
    }

    /**
     * Compress bytes using deflate-raw if supported and strictly smaller.
     * @param {Uint8Array} bytes
     * @returns {Promise<{bytes: Uint8Array, compressed: boolean}>}
     */
    async function compressIfSmaller(bytes) {
        var input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        if (!supportsCompression() || input.length < 32) {
            return { bytes: input, compressed: false };
        }
        try {
            var deflated = await pipeStream(input, new CompressionStream("deflate-raw"));
            if (deflated.length < input.length) {
                return { bytes: deflated, compressed: true };
            }
            return { bytes: input, compressed: false };
        } catch (_err) {
            return { bytes: input, compressed: false };
        }
    }

    /**
     * Decompress deflate-raw bytes.
     * @param {Uint8Array} bytes
     * @returns {Promise<Uint8Array>}
     */
    async function decompress(bytes) {
        if (!supportsCompression()) {
            throw new Error(
                "This payload is compressed, but your browser does not support DecompressionStream."
            );
        }
        try {
            return await pipeStream(bytes, new DecompressionStream("deflate-raw"));
        } catch (_err) {
            throw new Error("Decompression failed: payload may be corrupted.");
        }
    }

    /**
     * Pack a binary file with its filename and MIME type.
     * @param {string} fileName
     * @param {string} mimeType
     * @param {Uint8Array} fileBytes
     * @returns {Uint8Array}
     */
    function packFile(fileName, mimeType, fileBytes) {
        var cleanName = String(fileName || "secret.bin");
        var nameBytes = encoder.encode(cleanName);
        if (nameBytes.length > 65535) {
            throw new Error("Filename is too long to embed (max 65535 UTF-8 bytes).");
        }
        var mimeBytes = encoder.encode(String(mimeType || DEFAULT_MIME));
        if (mimeBytes.length > 255) {
            mimeBytes = encoder.encode(DEFAULT_MIME);
        }
        var data = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
        var out = new Uint8Array(2 + nameBytes.length + 1 + mimeBytes.length + data.length);
        out[0] = (nameBytes.length >>> 8) & 0xFF;
        out[1] = nameBytes.length & 0xFF;
        out.set(nameBytes, 2);
        var mimePos = 2 + nameBytes.length;
        out[mimePos] = mimeBytes.length & 0xFF;
        out.set(mimeBytes, mimePos + 1);
        out.set(data, mimePos + 1 + mimeBytes.length);
        return out;
    }

    /**
     * Unpack a binary file envelope created by packFile().
     * @param {Uint8Array} envelopeBytes
     * @returns {{fileName: string, mimeType: string, bytes: Uint8Array}}
     */
    function unpackFile(envelopeBytes) {
        var buf = envelopeBytes instanceof Uint8Array ? envelopeBytes : new Uint8Array(envelopeBytes);
        if (buf.length < 3) {
            throw new Error("Embedded file envelope is truncated.");
        }
        var nameLen = (buf[0] << 8) | buf[1];
        var mimePos = 2 + nameLen;
        if (mimePos >= buf.length) {
            throw new Error("Embedded file envelope has invalid filename length.");
        }
        var fileName = decoder.decode(buf.subarray(2, mimePos)) || "secret.bin";
        var mimeLen = buf[mimePos];
        var dataPos = mimePos + 1 + mimeLen;
        if (dataPos > buf.length) {
            throw new Error("Embedded file envelope has invalid MIME length.");
        }
        var mimeType = decoder.decode(buf.subarray(mimePos + 1, dataPos)) || DEFAULT_MIME;
        return {
            fileName: fileName,
            mimeType: mimeType,
            bytes: buf.subarray(dataPos)
        };
    }

    var api = {
        supportsCompression: supportsCompression,
        compressIfSmaller: compressIfSmaller,
        decompress: decompress,
        packFile: packFile,
        unpackFile: unpackFile
    };

    root.ChameleonCodec = api;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    }
})(typeof window !== "undefined" ? window : globalThis);
