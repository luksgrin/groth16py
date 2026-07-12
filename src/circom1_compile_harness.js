// Runs the legacy circom-1 compiler (`circom@0.0.35`, vendored in `vendor/circom1/`) inside a
// pure-Rust JS engine (boa) — no Node. It reproduces `circom@0.0.35`'s output exactly (it IS
// that compiler), so a recompiled circuit keeps the same wire order as the committed artifacts.
//
// The compiler is CommonJS (`require`/`module.exports`) and reads files via `fs`/`path`. This
// harness provides a minimal CommonJS loader + `fs`/`path`/`assert` shims; `fs.readFileSync` and
// the module sources are backed by Rust host functions (`__readFile`, `__moduleSource`). The
// entry point is `__compileCircom1(srcPath)`, which returns the compiled-circuit JSON string.

"use strict";

// --- console shim: circom logs progress/warnings; silence it (no Node console in boa). ---
var console = { log: function () {}, warn: function () {}, error: function () {}, info: function () {} };

// Normalize a path: collapse `.`/`..`, preserve a leading `/`.
function __norm(p) {
    var absolute = p.charAt(0) === "/";
    var parts = p.split("/");
    var out = [];
    for (var i = 0; i < parts.length; i++) {
        var s = parts[i];
        if (s === "" || s === ".") continue;
        if (s === "..") {
            if (out.length && out[out.length - 1] !== "..") out.pop();
            else if (!absolute) out.push("..");
        } else out.push(s);
    }
    return (absolute ? "/" : "") + out.join("/");
}

// The `-l` include search dirs (like circom-2's), set by Rust as a JSON global.
function __linkDirs() {
    try { return JSON.parse(globalThis.__LINK_DIRS_JSON__ || "[]"); } catch (e) { return []; }
}

// --- path shim: enough of Node's `path` for circom-1 include resolution. ---
var __path = {
    dirname: function (p) {
        var i = p.lastIndexOf("/");
        if (i < 0) return ".";
        if (i === 0) return "/";
        return p.slice(0, i);
    },
    // Include resolution. circom-1 calls `resolve(fileDir, includeStr)`; we extend it with a
    // search path (link_libraries): try the include relative to the file, then relative to each
    // link dir, then the include's basename in each link dir (handles `../node_modules/circomlib/
    // circuits/X.circom`-style includes against a vendored circomlib). First existing wins.
    resolve: function (base, rel) {
        if (rel === undefined) return __norm(base);
        if (rel.charAt(0) === "/") return __norm(rel);
        var candidates = [__norm(base + "/" + rel)];
        var basename = rel.replace(/^.*\//, "");
        var dirs = __linkDirs();
        for (var i = 0; i < dirs.length; i++) {
            candidates.push(__norm(dirs[i] + "/" + rel));
            candidates.push(__norm(dirs[i] + "/" + basename));
        }
        for (var j = 0; j < candidates.length; j++) {
            if (__fileExists(candidates[j])) return candidates[j];
        }
        return candidates[0]; // fall through: readFileSync will error with a clear path
    },
    join: function () {
        return __norm(Array.prototype.slice.call(arguments).join("/"));
    },
};

// --- fs shim: readFileSync backed by the Rust host. ---
var __fs = {
    readFileSync: function (name /*, enc */) {
        return __readFile(name);
    },
    existsSync: function (name) {
        try { __readFile(name); return true; } catch (e) { return false; }
    },
};

// --- assert shim. ---
function __assert(cond, msg) {
    if (!cond) throw new Error("AssertionError: " + (msg || "assertion failed"));
}
__assert.equal = function (a, b, msg) {
    if (a !== b) throw new Error("AssertionError: " + a + " != " + b + (msg ? " (" + msg + ")" : ""));
};
__assert.ok = __assert;

// --- CommonJS module loader over the Rust-embedded circom sources. ---
var __cache = {};
// require id -> embedded module key (see __moduleSource in Rust).
function __moduleKey(id) {
    if (id === "big-integer") return "big-integer";
    // strip directory + .js extension: "../parser/jaz.js" -> "jaz", "./exec" -> "exec".
    var base = id.replace(/^.*\//, "").replace(/\.js$/, "");
    return base;
}
function require(id) {
    if (id === "fs") return __fs;
    if (id === "path") return __path;
    if (id === "assert") return __assert;
    if (id === "util") return {};
    var key = __moduleKey(id);
    if (__cache[key]) return __cache[key].exports;
    var src = __moduleSource(key);
    var module = { exports: {} };
    __cache[key] = module;
    // Standard CommonJS wrapper: give the module its own `module`/`exports`/`require`.
    var factory = eval("(function (module, exports, require) {\n" + src + "\n})");
    factory(module, module.exports, require);
    return module.exports;
}

// --- Entry point: compile `srcPath` and return the circuit-definition JSON string. ---
function __compileCircom1(srcPath) {
    var compile = require("compiler"); // vendor/circom1/compiler.js: module.exports = compile
    globalThis.__result = null;
    globalThis.__error = null;
    // circom's `compile` is `async` (but performs no awaited I/O); drive the returned promise.
    compile(srcPath).then(
        function (def) { globalThis.__result = JSON.stringify(def); },
        function (e) { globalThis.__error = "" + (e && e.stack ? e.stack : e); }
    );
}
