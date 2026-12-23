/**
 * Project Chameleon — UI & browser utility helpers.
 */
(function (root) {
    "use strict";

    var encoder = new TextEncoder();
    var decoder = new TextDecoder("utf-8", { fatal: false });

    function getUtf8ByteLength(str) {
        return encoder.encode(str).length;
    }

    /**
     * Truncate a JS string so its UTF-8 encoding does not exceed maxBytes,
     * without splitting multi-byte UTF-8 sequences or surrogate pairs.
     * @param {string} str
     * @param {number} maxBytes
     * @returns {string}
     */
    function truncateUtf8(str, maxBytes) {
        if (maxBytes <= 0) return "";
        var bytes = encoder.encode(str);
        if (bytes.length <= maxBytes) return str;

        var end = maxBytes;
        // Walk back past any UTF-8 continuation bytes (10xxxxxx).
        while (end > 0 && (bytes[end] & 0xC0) === 0x80) {
            end--;
        }
        return decoder.decode(bytes.subarray(0, end));
    }

    function encodeUtf8(str) {
        return encoder.encode(str);
    }

    function decodeUtf8(bytes) {
        return decoder.decode(bytes);
    }

    function showStatus(el, message, type) {
        if (!el) return;
        if (!message) {
            el.textContent = "";
            el.className = "status-banner";
            el.hidden = true;
            return;
        }
        el.textContent = message;
        el.className = "status-banner status-" + (type || "info");
        el.hidden = false;
    }

    async function copyToClipboard(text) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            await navigator.clipboard.writeText(text);
            return;
        }
        // Fallback for restricted contexts (e.g., older file:// policies)
        var temp = document.createElement("textarea");
        temp.value = text;
        temp.setAttribute("readonly", "");
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(temp);
        if (!ok) {
            throw new Error("Could not copy to clipboard.");
        }
    }

    function triggerDownload(fileName, blob) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = fileName;
        a.style.display = "none";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        // Delay revoke so browsers finish initiating the download stream.
        setTimeout(function () {
            URL.revokeObjectURL(url);
        }, 1000);
    }

    function formatBytes(bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";
    }

    function formatDuration(seconds) {
        var total = Math.max(0, Math.round(seconds));
        var mins = Math.floor(total / 60);
        var secs = total % 60;
        return mins + ":" + (secs < 10 ? "0" : "") + secs;
    }

    function bindDropZone(dropArea, onFile) {
        if (!dropArea) return;
        var dragDepth = 0;

        function prevent(e) {
            e.preventDefault();
            e.stopPropagation();
        }

        dropArea.addEventListener("dragenter", function (e) {
            prevent(e);
            dragDepth++;
            dropArea.classList.add("is-dragover");
        });

        dropArea.addEventListener("dragover", function (e) {
            prevent(e);
            if (e.dataTransfer) {
                e.dataTransfer.dropEffect = "copy";
            }
            dropArea.classList.add("is-dragover");
        });

        dropArea.addEventListener("dragleave", function (e) {
            prevent(e);
            dragDepth = Math.max(0, dragDepth - 1);
            if (dragDepth === 0) {
                dropArea.classList.remove("is-dragover");
            }
        });

        dropArea.addEventListener("drop", function (e) {
            prevent(e);
            dragDepth = 0;
            dropArea.classList.remove("is-dragover");
            var files = e.dataTransfer && e.dataTransfer.files;
            if (files && files.length > 0) {
                onFile(files[0]);
            }
        });
    }

    var api = {
        getUtf8ByteLength: getUtf8ByteLength,
        truncateUtf8: truncateUtf8,
        encodeUtf8: encodeUtf8,
        decodeUtf8: decodeUtf8,
        showStatus: showStatus,
        copyToClipboard: copyToClipboard,
        triggerDownload: triggerDownload,
        formatBytes: formatBytes,
        formatDuration: formatDuration,
        bindDropZone: bindDropZone
    };

    root.ChameleonUI = api;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    }
})(typeof window !== "undefined" ? window : globalThis);
