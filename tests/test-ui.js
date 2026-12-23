"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const UI = require("../public/assets/js/ui.js");

test("getUtf8ByteLength counts multi-byte characters accurately", () => {
    assert.equal(UI.getUtf8ByteLength(""), 0);
    assert.equal(UI.getUtf8ByteLength("abc"), 3);
    assert.equal(UI.getUtf8ByteLength("é"), 2);
    assert.equal(UI.getUtf8ByteLength("語"), 3);
    assert.equal(UI.getUtf8ByteLength("🦎"), 4);
});

test("truncateUtf8 never splits multi-byte sequences or surrogate pairs", () => {
    assert.equal(UI.truncateUtf8("hello world", 5), "hello");
    assert.equal(UI.truncateUtf8("hello", 0), "");
    assert.equal(UI.truncateUtf8("hello", -10), "");
    // "a" (1B) + "🦎" (4B) = 5B; truncating at 3B or 4B must drop the whole emoji cleanly.
    assert.equal(UI.truncateUtf8("a🦎b", 4), "a");
    assert.equal(UI.truncateUtf8("a🦎b", 5), "a🦎");
    // "日" (3B) + "本" (3B) = 6B; truncating at 5B must keep only "日".
    assert.equal(UI.truncateUtf8("日本", 5), "日");
    assert.equal(UI.truncateUtf8("日本", 6), "日本");
});

test("formatBytes formats B, KB, and MB cleanly", () => {
    assert.equal(UI.formatBytes(0), "0 B");
    assert.equal(UI.formatBytes(512), "512 B");
    assert.equal(UI.formatBytes(1536), "1.5 KB");
    assert.equal(UI.formatBytes(2 * 1024 * 1024), "2.00 MB");
});

test("formatDuration handles rounding and negative values", () => {
    assert.equal(UI.formatDuration(-5), "0:00");
    assert.equal(UI.formatDuration(0), "0:00");
    assert.equal(UI.formatDuration(9.4), "0:09");
    assert.equal(UI.formatDuration(65), "1:05");
    assert.equal(UI.formatDuration(125.6), "2:06");
});
