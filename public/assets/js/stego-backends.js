/**
 * Project Chameleon — Container & distributed MP3 stego storage backends.
 * Implements ID3v2 PRIV, EOF Append, and Inter-Frame sync-safe Base64 modes.
 */
(function (root) {
    "use strict";

    var Header = root.ChameleonHeader || (typeof require === "function" ? require("./stego-header.js") : null);
    if (!Header) {
        throw new Error("ChameleonHeader module must be loaded before ChameleonBackends.");
    }

    var HEADER_BYTES = Header.HEADER_BYTES;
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

    function buildPrivFrame(version, headerBytes, payloadBytes) {
        var frameBodyLen = PRIV_OWNER.length + headerBytes.length + payloadBytes.length;
        var frame = new Uint8Array(10 + frameBodyLen);
        frame[0] = 0x50; frame[1] = 0x52; frame[2] = 0x49; frame[3] = 0x56; // "PRIV"
        if (version === 4) {
            frame.set(Header.intToSynchsafe(frameBodyLen), 4);
        } else {
            Header.writeUint32BE(frame, 4, frameBodyLen);
        }
        frame.set(PRIV_OWNER, 10);
        frame.set(headerBytes, 10 + PRIV_OWNER.length);
        frame.set(payloadBytes, 10 + PRIV_OWNER.length + headerBytes.length);
        return frame;
    }

    function findId3Priv(buf) {
        var pos = 0;
        while (pos + 10 <= buf.length && buf[pos] === 0x49 && buf[pos + 1] === 0x44 && buf[pos + 2] === 0x33) {
            var ver = buf[pos + 3];
            var flags = buf[pos + 5];
            var tagSize = Header.synchsafeToInt(buf, pos + 6);
            var tagStart = pos + 10;
            var tagEnd = tagStart + tagSize;
            if (tagEnd > buf.length) break;

            // Only scan ID3v2.3 / v2.4 without unsynchronisation.
            if ((ver === 3 || ver === 4) && (flags & 0x80) === 0) {
                var fPos = tagStart;
                if ((flags & 0x40) !== 0 && fPos + 4 <= tagEnd) {
                    var extSize = ver === 4 ? Header.synchsafeToInt(buf, fPos) : Header.readUint32BE(buf, fPos);
                    fPos += ver === 4 ? extSize : 4 + extSize;
                }
                while (fPos + 10 <= tagEnd) {
                    if (buf[fPos] === 0) break;
                    var isPriv =
                        buf[fPos] === 0x50 && buf[fPos + 1] === 0x52 &&
                        buf[fPos + 2] === 0x49 && buf[fPos + 3] === 0x56;
                    var fSize = ver === 4 ? Header.synchsafeToInt(buf, fPos + 4) : Header.readUint32BE(buf, fPos + 4);
                    var dataStart = fPos + 10;
                    var dataEnd = dataStart + fSize;
                    if (fSize <= 0 || dataEnd > tagEnd) break;

                    if (
                        isPriv &&
                        fSize >= PRIV_OWNER.length + HEADER_BYTES &&
                        Header.matchesBytes(buf, dataStart, PRIV_OWNER)
                    ) {
                        var bodyStart = dataStart + PRIV_OWNER.length;
                        var parsed = Header.parseHeaderBytes(buf.subarray(bodyStart, bodyStart + HEADER_BYTES));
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

            pos = tagEnd + ((flags & 0x10) !== 0 ? 10 : 0);
        }
        return null;
    }

    function embedId3Priv(src, bytes, headerBytes) {
        if (bytes.length > ID3_MAX_PAYLOAD) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds ID3v2 PRIV safety limit (" +
                ID3_MAX_PAYLOAD + " bytes)."
            );
        }

        var hasSimpleId3 =
            src.length >= 10 &&
            src[0] === 0x49 && src[1] === 0x44 && src[2] === 0x33 &&
            (src[3] === 3 || src[3] === 4) &&
            src[5] === 0x00;

        if (hasSimpleId3) {
            var ver = src[3];
            var existingSize = Header.synchsafeToInt(src, 6);
            var existingEnd = 10 + existingSize;
            if (existingEnd <= src.length) {
                var privFrame = buildPrivFrame(ver, headerBytes, bytes);
                var newTagSize = existingSize + privFrame.length;
                var out = new Uint8Array(10 + newTagSize + (src.length - existingEnd));
                out.set(src.subarray(0, 10), 0);
                out.set(Header.intToSynchsafe(newTagSize), 6);
                out.set(src.subarray(10, existingEnd), 10);
                out.set(privFrame, existingEnd);
                out.set(src.subarray(existingEnd), existingEnd + privFrame.length);
                return out;
            }
        }

        var freshPriv = buildPrivFrame(4, headerBytes, bytes);
        var wrapped = new Uint8Array(10 + freshPriv.length + src.length);
        wrapped[0] = 0x49; wrapped[1] = 0x44; wrapped[2] = 0x33;
        wrapped[3] = 0x04; wrapped[4] = 0x00; wrapped[5] = 0x00;
        wrapped.set(Header.intToSynchsafe(freshPriv.length), 6);
        wrapped.set(freshPriv, 10);
        wrapped.set(src, 10 + freshPriv.length);
        return wrapped;
    }

    function findEofTrailer(buf, audioEnd) {
        if (audioEnd < HEADER_BYTES) return null;
        var headerStart = audioEnd - HEADER_BYTES;
        var parsed = Header.parseHeaderBytes(buf.subarray(headerStart, audioEnd));
        if (!parsed) return null;
        var payloadStart = headerStart - parsed.length;
        if (payloadStart < 0) return null;
        return {
            info: parsed,
            payloadStart: payloadStart,
            payloadEnd: headerStart
        };
    }

    function embedEofAppend(src, audioEnd, bytes, headerBytes) {
        if (bytes.length > EOF_MAX_PAYLOAD) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds EOF Append safety limit (" +
                EOF_MAX_PAYLOAD + " bytes)."
            );
        }
        var tail = src.subarray(audioEnd); // ID3v1 TAG (128 B) if present, else empty
        var out = new Uint8Array(audioEnd + bytes.length + headerBytes.length + tail.length);
        out.set(src.subarray(0, audioEnd), 0);
        out.set(bytes, audioEnd);
        out.set(headerBytes, audioEnd + bytes.length);
        out.set(tail, audioEnd + bytes.length + headerBytes.length);
        return out;
    }

    function getInterFrameCapacityBytes(frameCount) {
        // Skip gap 0 so frames 0 and 1 stay contiguous for reliable decoder sync.
        var usableGaps = frameCount - 2;
        if (usableGaps < 1) return 0;
        var maxChars = usableGaps * INTER_FRAME_MAX_CHUNKS_PER_GAP * INTER_FRAME_CHUNK_CHARS;
        var maxDecoded = Math.floor((maxChars * 3) / 4) - HEADER_BYTES - 2;
        return Math.max(0, Math.min(INTER_FRAME_MAX_PAYLOAD, maxDecoded));
    }

    function findInterFramePayload(buf, parser) {
        var count = parser.getFrameCount();
        if (count < 2) return null;
        var b64 = "";
        for (var i = 0; i < count - 1; i++) {
            var cur = parser.getFrameBounds(i);
            var next = parser.getFrameBounds(i + 1);
            var pos = cur.offset + cur.length;
            var gapEnd = next.offset;
            while (pos + 5 <= gapEnd) {
                if (Header.matchesBytes(buf, pos, INTER_FRAME_MARKER)) {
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
        var parsed = Header.parseHeaderBytes(decoded.subarray(0, HEADER_BYTES));
        if (!parsed || HEADER_BYTES + parsed.length > decoded.length) return null;
        return {
            info: parsed,
            payload: decoded.subarray(HEADER_BYTES, HEADER_BYTES + parsed.length)
        };
    }

    function embedInterFrame(src, parser, bytes, headerBytes) {
        var frameCount = parser.getFrameCount();
        var maxCap = getInterFrameCapacityBytes(frameCount);
        if (bytes.length > maxCap) {
            throw new Error(
                "Payload (" + bytes.length + " bytes) exceeds Inter-Frame capacity (" +
                maxCap + " bytes) for this MP3."
            );
        }
        var usableGaps = frameCount - 2;
        if (usableGaps < 1) {
            throw new Error("MP3 file needs at least 3 valid frames for Inter-Frame mode.");
        }

        var combined = new Uint8Array(headerBytes.length + bytes.length);
        combined.set(headerBytes, 0);
        combined.set(bytes, headerBytes.length);
        var b64 = encodeBase64Bytes(combined);

        var chunkCount = Math.ceil(b64.length / INTER_FRAME_CHUNK_CHARS);
        var chunksByGap = [];
        for (var c = 0; c < chunkCount; c++) {
            var str = b64.slice(c * INTER_FRAME_CHUNK_CHARS, (c + 1) * INTER_FRAME_CHUNK_CHARS);
            var gapIdx = 1 + Math.floor((c * usableGaps) / chunkCount);
            if (!chunksByGap[gapIdx]) chunksByGap[gapIdx] = [];
            chunksByGap[gapIdx].push(str);
        }

        var out = new Uint8Array(src.length + chunkCount * 5 + b64.length);
        var readPos = 0;
        var writePos = 0;

        for (var i = 1; i < frameCount - 1; i++) {
            if (!chunksByGap[i]) continue;
            var cur = parser.getFrameBounds(i);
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
        return out;
    }

    var api = {
        ID3_MAX_PAYLOAD: ID3_MAX_PAYLOAD,
        EOF_MAX_PAYLOAD: EOF_MAX_PAYLOAD,
        INTER_FRAME_MAX_PAYLOAD: INTER_FRAME_MAX_PAYLOAD,
        findId3Priv: findId3Priv,
        embedId3Priv: embedId3Priv,
        findEofTrailer: findEofTrailer,
        embedEofAppend: embedEofAppend,
        getInterFrameCapacityBytes: getInterFrameCapacityBytes,
        findInterFramePayload: findInterFramePayload,
        embedInterFrame: embedInterFrame
    };

    root.ChameleonBackends = api;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    }
})(typeof window !== "undefined" ? window : globalThis);
