#!/usr/bin/env node
/**
 * Project Chameleon — Zero-dependency standalone binary builder.
 * Bundles cli.js + public/assets/js/* into a single CJS entry and invokes
 * Node's native `node --build-sea` (Node >=25.5 / 26+).
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const DIST = path.join(ROOT, "dist");
const MODULES = [
    "public/assets/js/crypto.js",
    "public/assets/js/codec.js",
    "public/assets/js/mp3-parser.js",
    "public/assets/js/stego-header.js",
    "public/assets/js/stego-backends.js",
    "public/assets/js/mp3-stego.js",
    "cli.js"
];

function stripShebang(src) {
    return src.startsWith("#!") ? src.slice(src.indexOf("\n") + 1) : src;
}

function buildBundle() {
    const parts = [
        '"use strict";',
        "const __origRequire = require;",
        "const __mods = Object.create(null);",
        "const __cache = Object.create(null);",
        "function __resolve(from, req) {",
        '  if (!req.startsWith(".")) return null;',
        '  const slash = from.lastIndexOf("/");',
        '  const base = slash >= 0 ? from.slice(0, slash + 1) : "";',
        '  const segs = (base + req).split("/");',
        "  const out = [];",
        "  for (let i = 0; i < segs.length; i++) {",
        '    const p = segs[i];',
        '    if (!p || p === ".") continue;',
        '    if (p === "..") out.pop();',
        "    else out.push(p);",
        "  }",
        '  return out.join("/");',
        "}",
        "function __load(id, from) {",
        "  const key = from ? __resolve(from, id) : id;",
        "  if (key && __mods[key]) {",
        "    if (!__cache[key]) {",
        "      const mod = { exports: {} };",
        "      __cache[key] = mod;",
        "      __mods[key](mod, mod.exports, function (r) { return __load(r, key); });",
        "    }",
        "    return __cache[key].exports;",
        "  }",
        "  return __origRequire(id);",
        "}"
    ];

    for (const rel of MODULES) {
        const src = stripShebang(fs.readFileSync(path.join(ROOT, rel), "utf8"));
        parts.push(
            "__mods[" + JSON.stringify(rel) + "] = function (module, exports, require) {\n" +
            src +
            "\n};"
        );
    }
    parts.push('__load("cli.js", null);');
    return parts.join("\n\n") + "\n";
}

function outputName() {
    const platform = process.platform === "win32" ? "win" : process.platform === "darwin" ? "macos" : "linux";
    const ext = process.platform === "win32" ? ".exe" : "";
    return "chameleon-" + platform + "-" + process.arch + ext;
}

function main() {
    fs.mkdirSync(DIST, { recursive: true });
    const bundlePath = path.join(DIST, "chameleon-bundle.cjs");
    const configPath = path.join(DIST, "sea-config.json");
    const outPath = path.join(DIST, outputName());

    fs.writeFileSync(bundlePath, buildBundle(), "utf8");
    const config = {
        main: bundlePath,
        output: outPath,
        disableExperimentalSEAWarning: true
    };
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", "utf8");

    console.log("Bundled:", path.relative(ROOT, bundlePath));
    console.log("Building SEA:", path.relative(ROOT, outPath));
    execFileSync(process.execPath, ["--build-sea", configPath], { stdio: "inherit" });

    const sizeMB = (fs.statSync(outPath).size / (1024 * 1024)).toFixed(1);
    console.log("Done:", outPath, "(" + sizeMB + " MB)");
}

main();
