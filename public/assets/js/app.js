/**
 * Project Chameleon — Application Controller.
 * Connects DOM events cleanly without inline handlers.
 */
(function () {
    "use strict";

    var UI = window.ChameleonUI;
    var CryptoMod = window.ChameleonCrypto;
    var Codec = window.ChameleonCodec;
    var Stego = window.MP3Stego;

    var state = {
        fileName: "",
        originalBuffer: null,
        stego: null,
        embeddedInfo: null,
        payloadMode: "text", // "text" | "file"
        secretFile: null,    // { name, type, bytes }
        origAudioUrl: null,
        stegoAudioUrl: null,
        encodedBlob: null,
        encodedFileName: "",
        extractedFile: null  // { fileName, mimeType, bytes }
    };

    var el = {
        status: document.getElementById("statusBanner"),
        dropSection: document.getElementById("dropSection"),
        dropArea: document.getElementById("dropArea"),
        selectFileBtn: document.getElementById("selectFileBtn"),
        sampleFileBtn: document.getElementById("sampleFileBtn"),
        fileInput: document.getElementById("fileInput"),

        embedSection: document.getElementById("embedSection"),
        embedFileMeta: document.getElementById("embedFileMeta"),
        modeTextBtn: document.getElementById("modeTextBtn"),
        modeFileBtn: document.getElementById("modeFileBtn"),
        textInputWrap: document.getElementById("textInputWrap"),
        fileInputWrap: document.getElementById("fileInputWrap"),
        embedMessage: document.getElementById("embedMessage"),
        byteCounter: document.getElementById("byteCounter"),
        secretFileInput: document.getElementById("secretFileInput"),
        secretFileMeta: document.getElementById("secretFileMeta"),
        storageMode: document.getElementById("storageMode"),
        storageHint: document.getElementById("storageHint"),
        autoSwitchBtn: document.getElementById("autoSwitchBtn"),
        compressToggle: document.getElementById("compressToggle"),
        scatterWrap: document.getElementById("scatterWrap"),
        scatterToggle: document.getElementById("scatterToggle"),
        encPwd: document.getElementById("encPwd"),
        clearBtn: document.getElementById("clearBtn"),
        embedBtn: document.getElementById("embedBtn"),
        downloadStegoBtn: document.getElementById("downloadStegoBtn"),
        embedResetBtn: document.getElementById("embedResetBtn"),

        audioPreviewWrap: document.getElementById("audioPreviewWrap"),
        origAudio: document.getElementById("origAudio"),
        stegoAudioWrap: document.getElementById("stegoAudioWrap"),
        stegoAudio: document.getElementById("stegoAudio"),
        inspectorBox: document.getElementById("inspectorBox"),

        extractSection: document.getElementById("extractSection"),
        extractFileMeta: document.getElementById("extractFileMeta"),
        extractedTextWrap: document.getElementById("extractedTextWrap"),
        extractMessage: document.getElementById("extractMessage"),
        copyBtn: document.getElementById("copyBtn"),
        extractedFileWrap: document.getElementById("extractedFileWrap"),
        extractedFileMeta: document.getElementById("extractedFileMeta"),
        downloadExtractedBtn: document.getElementById("downloadExtractedBtn"),
        decPwdWrap: document.getElementById("decPwdWrap"),
        decPwd: document.getElementById("decPwd"),
        extractBtn: document.getElementById("extractBtn"),
        extractResetBtn: document.getElementById("extractResetBtn")
    };

    function revokeUrl(url) {
        if (url) URL.revokeObjectURL(url);
    }

    function clearEncodedPreview() {
        revokeUrl(state.stegoAudioUrl);
        state.stegoAudioUrl = null;
        state.encodedBlob = null;
        state.encodedFileName = "";
        el.stegoAudio.removeAttribute("src");
        el.stegoAudio.load();
        el.stegoAudioWrap.hidden = true;
        el.downloadStegoBtn.hidden = true;
        el.inspectorBox.textContent = "";
        el.inspectorBox.hidden = true;
    }

    function clearOrigPreview() {
        revokeUrl(state.origAudioUrl);
        state.origAudioUrl = null;
        el.origAudio.removeAttribute("src");
        el.origAudio.load();
        el.audioPreviewWrap.hidden = true;
    }

    function showView(viewName) {
        el.dropSection.hidden = viewName !== "drop";
        el.embedSection.hidden = viewName !== "embed";
        el.extractSection.hidden = viewName !== "extract";
    }

    function setPayloadMode(mode) {
        state.payloadMode = mode;
        var isText = mode === "text";
        el.modeTextBtn.setAttribute("aria-pressed", String(isText));
        el.modeFileBtn.setAttribute("aria-pressed", String(!isText));
        el.modeTextBtn.classList.toggle("is-active", isText);
        el.modeFileBtn.classList.toggle("is-active", !isText);
        el.textInputWrap.hidden = !isText;
        el.fileInputWrap.hidden = isText;
        clearEncodedPreview();
        updateCounter();
    }

    function getStorageChoice() {
        var mode = el.storageMode.value;
        var storage = "frame-header";
        if (mode === "id3-priv" || mode === "eof-append" || mode === "inter-frame") {
            storage = mode;
        }
        return {
            mode: mode,
            storage: storage,
            stealth: mode === "stealth",
            isFrameHeader: storage === "frame-header",
            isHighCap: storage !== "frame-header"
        };
    }

    function formatStorageLabel(info) {
        if (info.storage === "id3-priv") return "ID3v2 PRIV";
        if (info.storage === "eof-append") return "EOF Append";
        if (info.storage === "inter-frame") return "Inter-Frame";
        return info.stealth ? "Stealth" : "Standard";
    }

    function updateStorageUI() {
        var choice = getStorageChoice();
        el.scatterWrap.hidden = !choice.isFrameHeader;
        if (!choice.isFrameHeader) {
            el.scatterToggle.checked = false;
        }
        if (choice.storage === "id3-priv") {
            el.storageHint.textContent =
                "ID3v2 PRIV stores up to 20 MB with zero audio frame changes. Visible to tag inspectors — use a strong password.";
            el.storageHint.classList.add("is-warn");
        } else if (choice.storage === "eof-append") {
            el.storageHint.textContent =
                "EOF Append adds payload after the last MP3 frame (before ID3v1). Zero audio/tag changes; increases file size.";
            el.storageHint.classList.remove("is-warn");
        } else if (choice.storage === "inter-frame") {
            el.storageHint.textContent =
                "Inter-Frame distributes sync-safe Base64 chunks (no 0xFF bytes) between MP3 frames. Zero header/tag edits.";
            el.storageHint.classList.remove("is-warn");
        } else if (choice.stealth) {
            el.storageHint.textContent =
                "Stealth writes only to the MPEG private bit (1 bit/frame). Zero changes to emphasis, copyright, or original flags.";
            el.storageHint.classList.remove("is-warn");
        } else {
            el.storageHint.textContent =
                "Standard writes 5 bits/frame for higher frame-header capacity. Combine with keyed scattering + password for stronger stealth.";
            el.storageHint.classList.remove("is-warn");
        }
    }

    function getEffectiveCapacity() {
        if (!state.stego) return 0;
        var choice = getStorageChoice();
        var rawCap = 0;
        if (choice.storage === "id3-priv") {
            rawCap = Stego.ID3_MAX_PAYLOAD;
        } else if (choice.storage === "eof-append") {
            rawCap = Stego.EOF_MAX_PAYLOAD;
        } else if (choice.storage === "inter-frame") {
            rawCap = state.stego.getInterFrameCapacityBytes();
        } else {
            rawCap = state.stego.getCapacityBytes(choice.stealth);
        }
        var overhead = el.encPwd.value.length > 0 ? CryptoMod.OVERHEAD_BYTES : 0;
        return Math.max(0, rawCap - overhead);
    }

    function createSampleMp3File() {
        // Silent CBR MPEG-1 Layer III (128 kbps, 44.1 kHz, 417 B/frame, 320 frames ≈ 8.4 s).
        var header = [0xFF, 0xFB, 0x90, 0x00];
        var frameLen = 417;
        var frameCount = 320;
        var buf = new Uint8Array(frameCount * frameLen);
        for (var i = 0; i < frameCount; i++) {
            buf.set(header, i * frameLen);
        }
        return new File([buf], "sample-chameleon.mp3", { type: "audio/mpeg" });
    }

    async function sha256Hex(buffer) {
        var digest = await crypto.subtle.digest("SHA-256", buffer);
        var bytes = new Uint8Array(digest);
        var hex = "";
        for (var i = 0; i < bytes.length; i++) {
            hex += bytes[i].toString(16).padStart(2, "0");
        }
        return hex;
    }

    function renderInspector(origSize, encSize, summary, origHash, encHash) {
        el.inspectorBox.textContent = "";
        var delta = encSize - origSize;
        var deltaLabel = delta === 0 ? "0 B" : (delta > 0 ? "+" : "-") + UI.formatBytes(Math.abs(delta));
        var rows = [
            ["Size diff", UI.formatBytes(origSize) + " → " + UI.formatBytes(encSize) + " (" + deltaLabel + ")", ""],
            ["Header / Mode", summary, ""],
            ["Original SHA-256", origHash, "inspector-hash"],
            ["Encoded SHA-256", encHash, "inspector-hash"]
        ];
        rows.forEach(function (item) {
            var row = document.createElement("div");
            row.className = "inspector-row";
            var label = document.createElement("span");
            label.className = "inspector-label";
            label.textContent = item[0] + ":";
            var val = document.createElement("span");
            if (item[2]) val.className = item[2];
            val.textContent = item[1];
            row.appendChild(label);
            row.appendChild(val);
            el.inspectorBox.appendChild(row);
        });
        el.inspectorBox.hidden = false;
    }

    function updateAutoSwitch(neededBytes, maxBytes) {
        if (!state.stego || neededBytes <= maxBytes) {
            el.autoSwitchBtn.hidden = true;
            el.autoSwitchBtn.removeAttribute("data-target-mode");
            return;
        }
        var choice = getStorageChoice();
        var overhead = el.encPwd.value.length > 0 ? CryptoMod.OVERHEAD_BYTES : 0;
        var candidates = [
            { mode: "standard", label: "Standard", cap: Math.max(0, state.stego.getCapacityBytes(false) - overhead), rank: 1 },
            { mode: "inter-frame", label: "Inter-Frame", cap: Math.max(0, state.stego.getInterFrameCapacityBytes() - overhead), rank: 2 },
            { mode: "eof-append", label: "EOF Append", cap: Math.max(0, Stego.EOF_MAX_PAYLOAD - overhead), rank: 3 },
            { mode: "id3-priv", label: "ID3v2 PRIV", cap: Math.max(0, Stego.ID3_MAX_PAYLOAD - overhead), rank: 4 }
        ];
        var curRank = choice.mode === "stealth" ? 0
            : choice.mode === "standard" ? 1
            : choice.mode === "inter-frame" ? 2
            : choice.mode === "eof-append" ? 3 : 4;
        var pick = candidates.find(function (c) {
            return c.rank > curRank && neededBytes <= c.cap;
        });
        if (!pick) {
            el.autoSwitchBtn.hidden = true;
            el.autoSwitchBtn.removeAttribute("data-target-mode");
            return;
        }
        el.autoSwitchBtn.dataset.targetMode = pick.mode;
        el.autoSwitchBtn.textContent = "Switch to " + pick.label + " (fits " + UI.formatBytes(neededBytes) + ")";
        el.autoSwitchBtn.hidden = false;
    }

    function updateCounter() {
        var choice = getStorageChoice();
        var maxBytes = getEffectiveCapacity();
        var note = el.encPwd.value.length > 0 ? " (includes 44 B AES-GCM overhead)" : "";
        var capLabel = choice.isHighCap ? UI.formatBytes(maxBytes) : maxBytes + " B";
        if (state.payloadMode === "file") {
            var packedSize = state.secretFile
                ? Codec.packFile(state.secretFile.name, state.secretFile.type, state.secretFile.bytes).length
                : 0;
            el.byteCounter.textContent =
                "Selected file envelope: " + UI.formatBytes(packedSize) + " · Max: " + capLabel +
                (el.compressToggle.checked ? " (compressed on embed)" : "") + note;
            el.byteCounter.classList.toggle("is-full", !el.compressToggle.checked && packedSize > maxBytes);
            updateAutoSwitch(packedSize, maxBytes);
            return;
        }

        var byteLen = UI.getUtf8ByteLength(el.embedMessage.value);
        var remaining = maxBytes - byteLen;
        el.byteCounter.textContent =
            (remaining >= 0
                ? "Remaining: " + (choice.isHighCap ? UI.formatBytes(remaining) : remaining + " B") + " / " + capLabel
                : "Raw: " + byteLen + " / " + maxBytes + " bytes" +
                  (el.compressToggle.checked ? " (will compress on embed)" : " (exceeds capacity)")) + note;
        el.byteCounter.classList.toggle("is-full", remaining < 0 || (!choice.isHighCap && remaining === 0 && maxBytes > 0));
        updateAutoSwitch(byteLen, maxBytes);
    }

    function describeMeta(meta) {
        return (
            state.fileName + " · " +
            UI.formatBytes(meta.byteLength) + " · " +
            UI.formatDuration(meta.durationSeconds) + " · " +
            "MPEG-" + meta.mpegVersion + " · " +
            meta.frameCount + " frames"
        );
    }

    function handleSecretFile(file) {
        if (!file) {
            state.secretFile = null;
            el.secretFileMeta.textContent = "No file selected.";
            updateCounter();
            return;
        }
        var reader = new FileReader();
        reader.onerror = function () {
            UI.showStatus(el.status, "Failed to read the secret file.", "error");
        };
        reader.onload = function () {
            state.secretFile = {
                name: file.name,
                type: file.type || "application/octet-stream",
                bytes: new Uint8Array(reader.result)
            };
            el.secretFileMeta.textContent =
                file.name + " · " + state.secretFile.type + " · " + UI.formatBytes(file.size);
            clearEncodedPreview();
            updateCounter();
        };
        reader.readAsArrayBuffer(file);
    }

    function handleFile(file) {
        UI.showStatus(el.status, "", "info");
        if (!file) return;

        if (!file.name.toLowerCase().endsWith(".mp3")) {
            UI.showStatus(el.status, "Please select a valid .mp3 file.", "error");
            return;
        }
        if (file.size === 0) {
            UI.showStatus(el.status, "The selected file is empty.", "error");
            return;
        }

        var reader = new FileReader();
        reader.onerror = function () {
            UI.showStatus(el.status, "Failed to read the selected file.", "error");
        };
        reader.onload = function () {
            try {
                var buffer = reader.result;
                var stego = new Stego(file.name, buffer);
                var meta = stego.getMetadata();

                clearEncodedPreview();
                clearOrigPreview();
                state.fileName = file.name;
                state.originalBuffer = buffer;
                state.stego = stego;
                state.embeddedInfo = stego.getEmbeddedInfo();
                state.extractedFile = null;

                if (state.embeddedInfo) {
                    var info = state.embeddedInfo;
                    var tags = [
                        formatStorageLabel(info),
                        info.isFile ? "File" : "Text",
                        info.encrypted ? "Encrypted" : "Unencrypted"
                    ];
                    if (info.scattered) tags.push("Scattered");
                    if (info.compressed) tags.push("Compressed");
                    var needsPwd = info.encrypted || info.scattered;
                    el.extractFileMeta.textContent =
                        describeMeta(meta) + " · Payload: " + info.length + " B · " + tags.join(" · ");
                    el.decPwdWrap.hidden = !needsPwd;
                    el.decPwd.value = "";
                    el.extractMessage.value = "";
                    el.extractedTextWrap.hidden = info.isFile;
                    el.extractedFileWrap.hidden = true;
                    showView("extract");
                    UI.showStatus(
                        el.status,
                        needsPwd
                            ? "Hidden protected " + (info.isFile ? "file" : "message") + " detected. Enter the password to extract."
                            : "Hidden " + (info.isFile ? "file" : "message") + " detected. Click Extract to reveal it.",
                        "info"
                    );
                } else {
                    var stdCap = stego.getCapacityBytes(false);
                    var stealthCap = stego.getCapacityBytes(true);
                    var interCap = stego.getInterFrameCapacityBytes();
                    el.embedFileMeta.textContent =
                        describeMeta(meta) +
                        " · Max: " + stealthCap + " B (Stealth) / " + stdCap + " B (Standard) / " +
                        UI.formatBytes(interCap) + " (Inter-Frame) / 20 MB (EOF / ID3v2)";
                    el.embedMessage.value = "";
                    el.encPwd.value = "";
                    state.secretFile = null;
                    el.secretFileInput.value = "";
                    el.secretFileMeta.textContent = "No file selected.";

                    state.origAudioUrl = URL.createObjectURL(new Blob([buffer], { type: "audio/mpeg" }));
                    el.origAudio.src = state.origAudioUrl;
                    el.audioPreviewWrap.hidden = false;

                    setPayloadMode("text");
                    updateStorageUI();
                    showView("embed");
                    el.embedBtn.disabled = false;
                    if (stdCap === 0) {
                        UI.showStatus(el.status, "MP3 is short for frame-header modes — switched to High-Capacity ID3v2 PRIV.", "warning");
                        el.storageMode.value = "id3-priv";
                        updateStorageUI();
                        updateCounter();
                    } else {
                        UI.showStatus(el.status, "MP3 loaded. Choose storage mode, payload, then click Embed & Preview.", "success");
                    }
                }
            } catch (err) {
                UI.showStatus(el.status, err.message || "Could not parse MP3 file.", "error");
                resetAll(false);
            }
        };
        reader.readAsArrayBuffer(file);
    }

    function setBusy(btn, busy, idleLabel, busyLabel) {
        btn.disabled = busy;
        btn.textContent = busy ? busyLabel : idleLabel;
    }

    async function onEmbedClick() {
        UI.showStatus(el.status, "", "info");
        if (!state.originalBuffer || !state.fileName) return;

        var isFile = state.payloadMode === "file";
        var rawPayload;
        if (isFile) {
            if (!state.secretFile) {
                UI.showStatus(el.status, "Select a secret file to hide first.", "warning");
                return;
            }
            rawPayload = Codec.packFile(state.secretFile.name, state.secretFile.type, state.secretFile.bytes);
        } else {
            var text = el.embedMessage.value;
            if (!text) {
                UI.showStatus(el.status, "Enter a message before embedding.", "warning");
                el.embedMessage.focus();
                return;
            }
            rawPayload = UI.encodeUtf8(text);
        }

        var password = el.encPwd.value;
        var choice = getStorageChoice();
        var wantScatter = choice.isFrameHeader && el.scatterToggle.checked;

        if (wantScatter && !password) {
            UI.showStatus(el.status, "Enter a password (min 8 chars) to enable keyed frame scattering.", "warning");
            el.encPwd.focus();
            return;
        }
        if (password && password.length < CryptoMod.MIN_PASSWORD_LENGTH) {
            UI.showStatus(
                el.status,
                "Password must be at least " + CryptoMod.MIN_PASSWORD_LENGTH + " characters long.",
                "error"
            );
            el.encPwd.focus();
            return;
        }

        var wantCompress = el.compressToggle.checked;
        var freshStego = new Stego(state.fileName, state.originalBuffer);

        try {
            setBusy(el.embedBtn, true, "Embed & Preview", password ? "Compressing & encrypting…" : "Embedding…");

            // Always compress BEFORE encrypting (ciphertext is incompressible).
            var compResult = wantCompress
                ? await Codec.compressIfSmaller(rawPayload)
                : { bytes: rawPayload, compressed: false };
            var finalPayload = password
                ? await CryptoMod.encrypt(compResult.bytes, password)
                : compResult.bytes;

            var embedOpts = {
                storage: choice.storage,
                encrypted: Boolean(password),
                compressed: compResult.compressed,
                stealth: choice.stealth,
                isFile: isFile,
                scattered: wantScatter
            };
            if (wantScatter) {
                var headerCtx = freshStego.getScatterContext(finalPayload, embedOpts);
                embedOpts.scatterSeed = await CryptoMod.deriveScatterSeed(password, headerCtx);
            }

            freshStego.embed(finalPayload, embedOpts);

            clearEncodedPreview();
            state.encodedBlob = freshStego.toBlob();
            state.encodedFileName = freshStego.getOutputFileName();
            state.stegoAudioUrl = URL.createObjectURL(state.encodedBlob);
            el.stegoAudio.src = state.stegoAudioUrl;
            el.stegoAudioWrap.hidden = false;
            el.downloadStegoBtn.hidden = false;

            var ratioNote = compResult.compressed
                ? " (compressed from " + rawPayload.length + " B → " + compResult.bytes.length + " B)"
                : "";
            var modeLabel = choice.isFrameHeader
                ? (choice.stealth ? "Stealth" : "Standard") + (wantScatter ? " + Scattered" : "")
                : formatStorageLabel({ storage: choice.storage, stealth: false });
            var summaryParts = [
                "CHM1",
                modeLabel,
                finalPayload.length + " B payload",
                compResult.compressed ? "Compressed" : "Raw",
                password ? "AES-256-GCM" : "Unencrypted"
            ];
            if (window.crypto && window.crypto.subtle) {
                var encBuf = await state.encodedBlob.arrayBuffer();
                var hashes = await Promise.all([
                    sha256Hex(state.originalBuffer),
                    sha256Hex(encBuf)
                ]);
                renderInspector(
                    state.originalBuffer.byteLength,
                    state.encodedBlob.size,
                    summaryParts.join(" · "),
                    hashes[0],
                    hashes[1]
                );
            }
            UI.showStatus(
                el.status,
                "Embedded " + finalPayload.length + " B" + ratioNote + " · " +
                modeLabel +
                (password ? " · AES-256-GCM" : " · unencrypted") +
                ". Compare A/B playback & inspector below, then download " + state.encodedFileName + ".",
                "success"
            );
        } catch (err) {
            clearEncodedPreview();
            UI.showStatus(el.status, err.message || "Embedding failed.", "error");
        } finally {
            setBusy(el.embedBtn, false, "Embed & Preview", "Embedding…");
        }
    }

    async function onExtractClick() {
        UI.showStatus(el.status, "", "info");
        if (!state.stego || !state.embeddedInfo) return;

        var password = el.decPwd.value;
        var needsPwd = state.embeddedInfo.encrypted || state.embeddedInfo.scattered;
        if (needsPwd && !password) {
            UI.showStatus(el.status, "Please enter the password to extract this payload.", "warning");
            el.decPwd.focus();
            return;
        }

        try {
            setBusy(el.extractBtn, true, "Extract", needsPwd ? "Decrypting…" : "Extracting…");
            var extractOpts = {};
            if (state.embeddedInfo.scattered) {
                extractOpts.scatterSeed = await CryptoMod.deriveScatterSeed(password, state.embeddedInfo.rawHeader);
            }
            var result = state.stego.extract(extractOpts);
            var bytes = result.encrypted
                ? await CryptoMod.decrypt(result.bytes, password)
                : result.bytes;
            if (result.compressed) {
                bytes = await Codec.decompress(bytes);
            }

            if (result.isFile) {
                var unpacked = Codec.unpackFile(bytes);
                state.extractedFile = unpacked;
                el.extractedTextWrap.hidden = true;
                el.extractedFileMeta.textContent =
                    unpacked.fileName + " · " + unpacked.mimeType + " · " + UI.formatBytes(unpacked.bytes.length);
                el.extractedFileWrap.hidden = false;
                UI.showStatus(el.status, "Hidden file extracted and integrity verified.", "success");
            } else {
                state.extractedFile = null;
                el.extractedFileWrap.hidden = true;
                el.extractedTextWrap.hidden = false;
                el.extractMessage.value = UI.decodeUtf8(bytes);
                UI.showStatus(el.status, "Secret message extracted and integrity verified.", "success");
            }
        } catch (err) {
            el.extractMessage.value = "";
            el.extractedFileWrap.hidden = true;
            UI.showStatus(el.status, err.message || "Extraction failed.", "error");
        } finally {
            setBusy(el.extractBtn, false, "Extract", "Extracting…");
        }
    }

    async function onCopyClick() {
        var text = el.extractMessage.value;
        if (!text) {
            UI.showStatus(el.status, "Nothing to copy yet.", "warning");
            return;
        }
        try {
            await UI.copyToClipboard(text);
            UI.showStatus(el.status, "Message copied to clipboard.", "success");
        } catch (err) {
            UI.showStatus(el.status, err.message || "Clipboard copy failed.", "error");
        }
    }

    function resetAll(clearStatus) {
        clearEncodedPreview();
        clearOrigPreview();
        state.fileName = "";
        state.originalBuffer = null;
        state.stego = null;
        state.embeddedInfo = null;
        state.secretFile = null;
        state.extractedFile = null;
        el.fileInput.value = "";
        el.secretFileInput.value = "";
        el.embedMessage.value = "";
        el.extractMessage.value = "";
        el.encPwd.value = "";
        el.decPwd.value = "";
        el.embedBtn.disabled = false;
        showView("drop");
        if (clearStatus !== false) {
            UI.showStatus(el.status, "", "info");
        }
    }

    function registerServiceWorker() {
        var isLocal = location.hostname === "localhost" || location.hostname === "127.0.0.1";
        if ("serviceWorker" in navigator && (location.protocol === "https:" || isLocal)) {
            navigator.serviceWorker.register("./sw.js").catch(function () {
                // Silent no-op if SW registration is blocked by browser policy.
            });
        }
    }

    function init() {
        if (!Codec.supportsCompression()) {
            el.compressToggle.checked = false;
            el.compressToggle.disabled = true;
        }

        el.selectFileBtn.addEventListener("click", function () {
            el.fileInput.click();
        });
        el.sampleFileBtn.addEventListener("click", function () {
            handleFile(createSampleMp3File());
        });
        el.autoSwitchBtn.addEventListener("click", function () {
            var target = el.autoSwitchBtn.dataset.targetMode;
            if (!target) return;
            el.storageMode.value = target;
            clearEncodedPreview();
            updateStorageUI();
            updateCounter();
            UI.showStatus(
                el.status,
                "Switched algorithm to " + formatStorageLabel(getStorageChoice()) + ".",
                "info"
            );
        });
        el.fileInput.addEventListener("change", function () {
            var file = el.fileInput.files && el.fileInput.files[0];
            handleFile(file);
        });
        el.dropArea.addEventListener("keydown", function (e) {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                el.fileInput.click();
            }
        });
        UI.bindDropZone(el.dropArea, handleFile);

        el.modeTextBtn.addEventListener("click", function () { setPayloadMode("text"); });
        el.modeFileBtn.addEventListener("click", function () { setPayloadMode("file"); });
        el.secretFileInput.addEventListener("change", function () {
            var f = el.secretFileInput.files && el.secretFileInput.files[0];
            handleSecretFile(f);
        });

        el.embedMessage.addEventListener("input", function () {
            clearEncodedPreview();
            updateCounter();
        });
        el.encPwd.addEventListener("input", function () {
            clearEncodedPreview();
            updateCounter();
        });
        el.storageMode.addEventListener("change", function () {
            clearEncodedPreview();
            updateStorageUI();
            updateCounter();
        });
        el.scatterToggle.addEventListener("change", function () {
            clearEncodedPreview();
        });
        el.compressToggle.addEventListener("change", function () {
            clearEncodedPreview();
            updateCounter();
        });

        el.clearBtn.addEventListener("click", function () {
            el.embedMessage.value = "";
            el.embedMessage.focus();
            clearEncodedPreview();
            updateCounter();
        });

        el.embedBtn.addEventListener("click", onEmbedClick);
        el.downloadStegoBtn.addEventListener("click", function () {
            if (state.encodedBlob) {
                UI.triggerDownload(state.encodedFileName, state.encodedBlob);
            }
        });

        el.extractBtn.addEventListener("click", onExtractClick);
        el.copyBtn.addEventListener("click", onCopyClick);
        el.downloadExtractedBtn.addEventListener("click", function () {
            if (state.extractedFile) {
                var blob = new Blob([state.extractedFile.bytes], { type: state.extractedFile.mimeType });
                UI.triggerDownload(state.extractedFile.fileName, blob);
            }
        });

        el.embedResetBtn.addEventListener("click", function () { resetAll(true); });
        el.extractResetBtn.addEventListener("click", function () { resetAll(true); });

        registerServiceWorker();
    }

    init();
})();
