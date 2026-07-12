// Legacy circom-1 witness calculator, self-contained for a pure-Rust JS engine (boa).
//
// The circom-1 compiled circuit (`withdraw.json`) stores each template/function as a JS code
// string that calls a `ctx` host object (`setVar`/`getVar`/`getSignal`/`setSignal`/`setPin`/
// `getPin`/`callFunction`/`assert`) and a `big-integer`-style `bigInt` API, with `__P__`/
// `__MASK__` in scope. This file provides those, plus the `RTCtx` interpreter and driver — a
// faithful port of snarkjs 0.1.x `bigint.js` + `circuit.js` + `calculateWitness.js` (GPL-3.0,
// same license as this crate). `calculateWitnessJSON(circuitDef, inputSignals)` returns the
// witness (`nVars` entries) as decimal strings.

"use strict";

// `__P__`/`__MASK__` are used with the bigInt method surface (`__P__.sub(...)`), so they must be
// BI wrappers, not raw native BigInt. `bigInt`/`BI` are function declarations (hoisted), so they
// are callable here even though defined below.
var __P__ = bigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");
var __MASK__ = bigInt("28948022309329048855892746252171976963317496166410141009864396001978282409983");

// --- bigInt shim: a wrapper over native BigInt exposing the big-integer method surface the
// generated code uses. The generated code always applies `.mod(__P__)` where reduction is
// needed, so the arithmetic ops are plain (non-reducing); `.mod` returns a non-negative rep.
function BI(v) { this.v = v; }
function bigInt(x) {
    if (x instanceof BI) return new BI(x.v);
    if (typeof x === "bigint") return new BI(x);
    if (typeof x === "boolean") return new BI(x ? 1n : 0n);
    return new BI(BigInt(x)); // string or number (decimal)
}
function _v(x) { return (x instanceof BI) ? x.v : bigInt(x).v; }
BI.prototype.add = function (o) { return new BI(this.v + _v(o)); };
BI.prototype.sub = function (o) { return new BI(this.v - _v(o)); };
BI.prototype.mul = function (o) { return new BI(this.v * _v(o)); };
BI.prototype.div = function (o) { return new BI(this.v / _v(o)); };
BI.prototype.and = function (o) { return new BI(this.v & _v(o)); };
BI.prototype.shr = function (o) { return new BI(this.v >> _v(o)); };
BI.prototype.shl = function (o) { return new BI(this.v << _v(o)); };
BI.prototype.mod = function (o) { var m = _v(o); var r = this.v % m; return new BI(r < 0n ? r + m : r); };
BI.prototype.modPow = function (e, m) {
    var mm = _v(m), acc = 1n, base = this.v % mm, exp = _v(e);
    if (base < 0n) base += mm;
    while (exp > 0n) {
        if (exp & 1n) acc = (acc * base) % mm;
        base = (base * base) % mm;
        exp >>= 1n;
    }
    return new BI(acc);
};
BI.prototype.inverse = function (m) {
    // extended Euclid: this^-1 mod m
    var mm = _v(m), a = ((this.v % mm) + mm) % mm, b = mm, x0 = 0n, x1 = 1n;
    while (a > 1n) {
        var q = a / b, t = b; b = a % b; a = t;
        t = x0; x0 = x1 - q * x0; x1 = t;
    }
    return new BI(x1 < 0n ? x1 + mm : x1);
};
BI.prototype.greater = function (o) { return this.v > _v(o); };
BI.prototype.gt = BI.prototype.greater;
BI.prototype.lesser = function (o) { return this.v < _v(o); };
BI.prototype.lt = BI.prototype.lesser;
BI.prototype.greaterOrEquals = function (o) { return this.v >= _v(o); };
BI.prototype.lesserOrEquals = function (o) { return this.v <= _v(o); };
BI.prototype.equals = function (o) { return this.v === _v(o); };
BI.prototype.eq = BI.prototype.equals;
BI.prototype.neq = function (o) { return this.v !== _v(o); };
BI.prototype.isZero = function () { return this.v === 0n; };
BI.prototype.isOdd = function () { return (this.v & 1n) === 1n; };
BI.prototype.toString = function () { return this.v.toString(); };

// --- Circuit: eval the template/function code strings into callables (snarkjs circuit.js). ---
function Circuit(def) {
    this.def = def;
    this.nVars = def.nVars;
    this.nSignals = def.nSignals;
    this.nInputs = def.nInputs;
    this.nOutputs = def.nOutputs;
    this.nPubInputs = def.nPubInputs;
    this.signalName2Idx = def.signalName2Idx;
    this.components = def.components;
    this.signals = def.signals;

    this.templates = {};
    for (var t in def.templates) {
        this.templates[t] = eval("(" + def.templates[t] + ")");
    }
    this.functions = {};
    for (var f in def.functions) {
        this.functions[f] = {
            params: def.functions[f].params,
            func: eval("(" + def.functions[f].func + ")"),
        };
    }
}
Circuit.prototype.getSignalIdx = function (name) {
    var i = this.signalName2Idx[name];
    if (typeof i !== "undefined") return i;
    if (!isNaN(name)) return Number(name);
    throw new Error("Invalid signal identifier: " + name);
};
Circuit.prototype.inputIdx = function (i) { return this.nOutputs + 1 + i; };

// --- RTCtx: the witness runtime (snarkjs calculateWitness.js RTCtx). ---
function RTCtx(circuit) {
    this.circuit = circuit;
    this.scopes = [];
    this.witness = new Array(circuit.nSignals);
    this.currentComponent = null;
    this.notInitSignals = {};
    for (var c = 0; c < circuit.components.length; c++) {
        this.notInitSignals[c] = circuit.components[c].inputSignals;
    }
}
RTCtx.prototype._sels2str = function (sels) {
    var res = "";
    for (var i = 0; i < sels.length; i++) res += "[" + sels[i] + "]";
    return res;
};
RTCtx.prototype.setSignalFullName = function (fullName, value) {
    var sId = this.circuit.getSignalIdx(fullName);
    var firstInit = typeof this.witness[sId] === "undefined";
    this.witness[sId] = bigInt(value);
    var trig = this.circuit.signals[sId].triggerComponents;
    var toCall = [];
    for (var i = 0; i < trig.length; i++) {
        var idCmp = trig[i];
        if (firstInit) this.notInitSignals[idCmp]--;
        toCall.push(idCmp);
    }
    for (var j = 0; j < toCall.length; j++) {
        if (this.notInitSignals[toCall[j]] === 0) this.triggerComponent(toCall[j]);
    }
    return this.witness[sId];
};
RTCtx.prototype.getSignalFullName = function (fullName) {
    var sId = this.circuit.getSignalIdx(fullName);
    if (typeof this.witness[sId] === "undefined") throw new Error("Signal not initialized: " + fullName);
    return this.witness[sId];
};
RTCtx.prototype.setSignal = function (name, sels, value) {
    var fullName = this.currentComponent ? this.currentComponent + "." + name : name;
    fullName += this._sels2str(sels);
    return this.setSignalFullName(fullName, value);
};
RTCtx.prototype.getSignal = function (name, sels) {
    var fullName = name === "one" ? "one" : this.currentComponent + "." + name;
    fullName += this._sels2str(sels);
    return this.getSignalFullName(fullName);
};
RTCtx.prototype.setPin = function (cName, cSels, sName, sSels, value) {
    var fullName = cName === "one" ? "one" : this.currentComponent + "." + cName;
    fullName += this._sels2str(cSels) + "." + sName + this._sels2str(sSels);
    return this.setSignalFullName(fullName, value);
};
RTCtx.prototype.getPin = function (cName, cSels, sName, sSels) {
    var fullName = cName === "one" ? "one" : this.currentComponent + "." + cName;
    fullName += this._sels2str(cSels) + "." + sName + this._sels2str(sSels);
    return this.getSignalFullName(fullName);
};
RTCtx.prototype.setVar = function (name, sels, value) {
    function setVarArray(a, sels2, value) {
        if (sels2.length === 1) { a[sels2[0]] = value; }
        else { if (typeof a[sels2[0]] === "undefined") a[sels2[0]] = []; setVarArray(a[sels2[0]], sels2.slice(1), value); }
    }
    var scope = this.scopes[this.scopes.length - 1];
    if (sels.length === 0) scope[name] = value;
    else { if (typeof scope[name] === "undefined") scope[name] = []; setVarArray(scope[name], sels, value); }
    return value;
};
RTCtx.prototype.getVar = function (name, sels) {
    function select(a, sels2) { return sels2.length === 0 ? a : select(a[sels2[0]], sels2.slice(1)); }
    for (var i = this.scopes.length - 1; i >= 0; i--) {
        if (typeof this.scopes[i][name] !== "undefined") return select(this.scopes[i][name], sels);
    }
    throw new Error("Variable not defined: " + name);
};
RTCtx.prototype.callFunction = function (functionName, params) {
    var fn = this.circuit.functions[functionName];
    var newScope = {};
    for (var p = 0; p < fn.params.length; p++) newScope[fn.params[p]] = params[p];
    var oldScope = this.scopes;
    this.scopes = [this.scopes[0], newScope];
    var res = fn.func(this);
    this.scopes = oldScope;
    return res;
};
RTCtx.prototype.triggerComponent = function (c) {
    this.notInitSignals[c]--;
    var oldComponent = this.currentComponent;
    this.currentComponent = this.circuit.components[c].name;
    var template = this.circuit.components[c].template;
    var newScope = {};
    var params = this.circuit.components[c].params;
    for (var p in params) newScope[p] = params[p];
    var oldScope = this.scopes;
    this.scopes = [this.scopes[0], newScope];
    this.circuit.templates[template](this);
    this.scopes = oldScope;
    this.currentComponent = oldComponent;
};
RTCtx.prototype.assert = function (a, b, errStr) {
    if (bigInt(a).v !== bigInt(b).v) {
        throw new Error("Constraint doesn't match " + this.currentComponent + ": " + errStr +
            " -> " + bigInt(a).toString() + " != " + bigInt(b).toString());
    }
};

// --- Driver (snarkjs calculateWitness). `inputSignals`: { name: decimalString | nested[] }. ---
function calculateWitnessJSON(circuitDef, inputSignals) {
    var circuit = new Circuit(circuitDef);
    var ctx = new RTCtx(circuit);
    // The single global scope shared across components/functions (scopes[0]).
    ctx.scopes = [{}];

    function iterateSelector(values, sels, cb) {
        if (!Array.isArray(values)) return cb(sels, values);
        for (var i = 0; i < values.length; i++) { sels.push(i); iterateSelector(values[i], sels, cb); sels.pop(); }
    }

    ctx.setSignal("one", [], bigInt(1));

    for (var c in ctx.notInitSignals) {
        if (ctx.notInitSignals[c] === 0) ctx.triggerComponent(Number(c));
    }

    for (var s in inputSignals) {
        ctx.currentComponent = "main";
        iterateSelector(inputSignals[s], [], function (selector, value) {
            if (typeof value === "undefined") throw new Error("Signal not defined: " + s);
            ctx.setSignal(s, selector, bigInt(value));
        });
    }
    ctx.currentComponent = null;

    for (var i = 0; i < circuit.nInputs; i++) {
        var idx = circuit.inputIdx(i);
        if (typeof ctx.witness[idx] === "undefined") throw new Error("Input Signal not assigned: index " + idx);
    }
    for (var k = 0; k < circuit.nVars; k++) {
        if (typeof ctx.witness[k] === "undefined") throw new Error("Signal not assigned: index " + k);
    }

    var out = new Array(circuit.nVars);
    for (var w = 0; w < circuit.nVars; w++) out[w] = ctx.witness[w].toString();
    return out;
}
