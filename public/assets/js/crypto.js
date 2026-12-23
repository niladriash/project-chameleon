/**
 * Project Chameleon — Web Crypto module (zero dependencies).
 *
 * Uses PBKDF2-HMAC-SHA256 for key derivation and AES-256-GCM for
 * authenticated encryption (detects wrong passwords and tampering).
 *
 * Binary payload layout:
 *   [0..15]  16-byte random salt
 *   [16..27] 12-byte random IV (nonce)
 *   [28..]   AES-256-GCM ciphertext + 16-byte authentication tag
 */
(function (root) {
    "use strict";

    var SALT_LENGTH = 16;
    var IV_LENGTH = 12;
    var TAG_LENGTH_BYTES = 16;
    var OVERHEAD_BYTES = SALT_LENGTH + IV_LENGTH + TAG_LENGTH_BYTES;
    var PBKDF2_ITERATIONS = 210000;
    var MIN_PASSWORD_LENGTH = 8;

    function getSubtle() {
        var c = root.crypto || (typeof globalThis !== "undefined" ? globalThis.crypto : null);
        if (!c || !c.subtle || typeof c.getRandomValues !== "function") {
            throw new Error(
                "Web Crypto API is unavailable in this browser context. Serve the app over HTTPS or localhost."
            );
        }
        return c;
    }

    function encodePassword(password) {
        return new TextEncoder().encode(password);
    }

    async function deriveKey(cryptoObj, password, salt, usages) {
        var baseKey = await cryptoObj.subtle.importKey(
            "raw",
            encodePassword(password),
            "PBKDF2",
            false,
            ["deriveKey"]
        );
        return cryptoObj.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: PBKDF2_ITERATIONS,
                hash: "SHA-256"
            },
            baseKey,
            { name: "AES-GCM", length: 256 },
            false,
            usages
        );
    }

    /**
     * Encrypt raw bytes with a passphrase using PBKDF2 + AES-256-GCM.
     * @param {Uint8Array} plainBytes
     * @param {string} password
     * @returns {Promise<Uint8Array>}
     */
    async function encrypt(plainBytes, password) {
        if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
            throw new Error("Password must be at least " + MIN_PASSWORD_LENGTH + " characters long.");
        }
        var cryptoObj = getSubtle();
        var salt = cryptoObj.getRandomValues(new Uint8Array(SALT_LENGTH));
        var iv = cryptoObj.getRandomValues(new Uint8Array(IV_LENGTH));
        var key = await deriveKey(cryptoObj, password, salt, ["encrypt"]);

        var cipherBuffer = await cryptoObj.subtle.encrypt(
            { name: "AES-GCM", iv: iv, tagLength: TAG_LENGTH_BYTES * 8 },
            key,
            plainBytes
        );
        var cipherBytes = new Uint8Array(cipherBuffer);

        var out = new Uint8Array(SALT_LENGTH + IV_LENGTH + cipherBytes.length);
        out.set(salt, 0);
        out.set(iv, SALT_LENGTH);
        out.set(cipherBytes, SALT_LENGTH + IV_LENGTH);
        return out;
    }

    /**
     * Decrypt bytes produced by encrypt(). Throws on wrong password or tampering.
     * @param {Uint8Array} encryptedBytes
     * @param {string} password
     * @returns {Promise<Uint8Array>}
     */
    async function decrypt(encryptedBytes, password) {
        if (typeof password !== "string" || password.length === 0) {
            throw new Error("Password is required to decrypt this message.");
        }
        if (!(encryptedBytes instanceof Uint8Array) || encryptedBytes.length < OVERHEAD_BYTES) {
            throw new Error("Encrypted payload is truncated or invalid.");
        }
        var cryptoObj = getSubtle();
        var salt = encryptedBytes.subarray(0, SALT_LENGTH);
        var iv = encryptedBytes.subarray(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
        var ciphertext = encryptedBytes.subarray(SALT_LENGTH + IV_LENGTH);
        var key = await deriveKey(cryptoObj, password, salt, ["decrypt"]);

        try {
            var plainBuffer = await cryptoObj.subtle.decrypt(
                { name: "AES-GCM", iv: iv, tagLength: TAG_LENGTH_BYTES * 8 },
                key,
                ciphertext
            );
            return new Uint8Array(plainBuffer);
        } catch (_err) {
            throw new Error("Decryption failed: incorrect password or corrupted data.");
        }
    }

    /**
     * Derive a deterministic 16-byte PRNG seed for keyed frame scattering.
     * Uses SHA-256 over password + domain separator + 13-byte stego header.
     * @param {string} password
     * @param {Uint8Array} headerContext
     * @returns {Promise<Uint8Array>}
     */
    async function deriveScatterSeed(password, headerContext) {
        if (typeof password !== "string" || password.length === 0) {
            throw new Error("Password is required for keyed frame scattering.");
        }
        var cryptoObj = getSubtle();
        var pwdBytes = encodePassword(password);
        var domain = new TextEncoder().encode(":chm-scatter-v1:");
        var ctx = headerContext instanceof Uint8Array ? headerContext : new Uint8Array(headerContext || 0);
        var combined = new Uint8Array(pwdBytes.length + domain.length + ctx.length);
        combined.set(pwdBytes, 0);
        combined.set(domain, pwdBytes.length);
        combined.set(ctx, pwdBytes.length + domain.length);
        var digest = await cryptoObj.subtle.digest("SHA-256", combined);
        return new Uint8Array(digest).subarray(0, 16);
    }

    var api = {
        OVERHEAD_BYTES: OVERHEAD_BYTES,
        MIN_PASSWORD_LENGTH: MIN_PASSWORD_LENGTH,
        PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
        encrypt: encrypt,
        decrypt: decrypt,
        deriveScatterSeed: deriveScatterSeed
    };

    root.ChameleonCrypto = api;
    if (typeof module !== "undefined" && module.exports) {
        module.exports = api;
    }
})(typeof window !== "undefined" ? window : globalThis);
