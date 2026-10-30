"use strict";
// Tests of the pure part of the approvals page: agent text in, a tree of plain
// objects out. The page turns that tree into elements with textContent only, so
// what these tests pin is what can ever reach the DOM.
const test = require("node:test");
const assert = require("node:assert/strict");
const { lexer } = require("../vendor/marked.umd.js");
const SafeMd = require("./render.js");

const parse = (text) => SafeMd.parse(text, lexer);

// Every node type the renderer is allowed to emit.
const BLOCKS = new Set(["p", "h", "code", "quote", "list", "table", "hr", "lit"]);
const INLINES = new Set(["s", "b", "i", "del", "code", "br", "a", "img", "lit"]);

function walk(nodes, f, depth = 0) {
  for (const n of nodes) {
    f(n, depth);
    for (const key of ["c", "head"]) {
      if (Array.isArray(n[key])) {
        if (n.t === "table") for (const cell of n.head) walk(cell, f, depth + 1);
        else walk(n[key], f, depth + 1);
      }
    }
    if (n.t === "table") for (const row of n.rows) for (const cell of row) walk(cell, f, depth + 1);
    if (n.t === "list") for (const it of n.items) walk(it.c, f, depth + 1);
  }
}

function allowed(tree) {
  walk(tree.blocks, (n) => {
    assert.ok(BLOCKS.has(n.t) || INLINES.has(n.t), "node type " + n.t);
    for (const k of Object.keys(n)) {
      assert.ok(!/^(html|src|href|srcdoc|on.*|style|innerHTML)$/i.test(k), "node carries " + k);
    }
  });
}

function texts(tree) {
  const out = [];
  walk(tree.blocks, (n) => {
    for (const k of ["s", "alt", "host"]) if (typeof n[k] === "string") out.push(n[k]);
    if (n.link) out.push(n.link.host || "");
  });
  return out.join("\n");
}

test("a plain document becomes headings, paragraphs, lists, tables and code", () => {
  const tree = parse([
    "# Title", "", "Some *emphasis*, **strong**, ~~gone~~ and `code`.", "",
    "3. three", "4. four", "", "- [ ] open", "- [x] done", "",
    "| a | b |", "|---|---|", "| 1 | 2 |", "", "> quote", "", "---", "", "```go", "x := 1", "```",
  ].join("\n"));
  assert.equal(tree.ok, true);
  allowed(tree);
  const kinds = tree.blocks.map((b) => b.t);
  assert.deepEqual(kinds, ["h", "p", "list", "list", "table", "quote", "hr", "code"]);
  assert.equal(tree.blocks[0].n, 1);
  assert.equal(tree.blocks[2].ordered, true);
  assert.equal(tree.blocks[2].start, 3);
  assert.deepEqual(tree.blocks[3].items.map((i) => i.task), [false, true]);
  assert.deepEqual(tree.blocks[4].head.map((c) => c[0].s), ["a", "b"]);
  assert.equal(tree.blocks[7].lang, "go");
  assert.equal(tree.blocks[7].s, "x := 1");
});

test("raw html never becomes markup: it stays visible literal text", () => {
  const hostile = [
    "<script>alert(1)</script>",
    "text <img src=x onerror=alert(1)> more",
    "<iframe src=//evil.test></iframe>",
    "<style>*{display:none}</style>",
    "<svg onload=alert(1)><a xlink:href=javascript:alert(1)>x</a></svg>",
    "<details open ontoggle=alert(1)><summary>s</summary></details>",
    "<!-- c --><b>bold</b>",
  ].join("\n\n");
  const tree = parse(hostile);
  assert.equal(tree.ok, true);
  allowed(tree);
  const shown = texts(tree);
  for (const needle of ["<script>alert(1)</script>", "onerror=alert(1)", "<iframe src=//evil.test>", "<style>", "<svg onload"]) {
    assert.ok(shown.includes(needle), "literal " + needle + " in " + JSON.stringify(shown));
  }
});

test("only http, https and mailto links are safe, the rest are blocked and say why", () => {
  const cases = {
    "http://a.test/x": true, "https://a.test/x": true, "mailto:me@a.test": true,
    "javascript:alert(1)": false, "JaVaScRiPt:alert(1)": false, " javascript:alert(1)": false,
    "java\tscript:alert(1)": false, "data:text/html,<script>alert(1)</script>": false,
    "vbscript:x": false, "file:///etc/passwd": false, "//evil.test/x": false, "/relative": false, "#frag": false,
    "blob:https://a.test/uuid": false, "": false,
  };
  for (const [href, safe] of Object.entries(cases)) {
    const l = SafeMd.linkInfo(href, "label");
    assert.equal(l.safe, safe, JSON.stringify(href));
    if (!safe) assert.ok(l.why, "blocked link says why: " + JSON.stringify(href));
  }
  const tree = parse("[go](javascript:alert(1)) and [ok](https://a.test/p?q=1)");
  allowed(tree);
  const links = [];
  walk(tree.blocks, (n) => { if (n.t === "a") links.push(n.link); });
  assert.deepEqual(links.map((l) => l.safe), [false, true]);
  assert.equal(links[1].host, "a.test");
});

test("a malformed mailto link is reported unsafe instead of throwing", () => {
  for (const href of ["mailto:%zz@example.test", "mailto:%E0%A4%A@example.test"]) {
    const l = SafeMd.linkInfo(href, "mail");
    assert.equal(l.safe, false, href);
    assert.ok(l.why, href);
  }
});

test("a tree that cannot be built falls back to the exact text", () => {
  const boom = () => [{ type: "paragraph", get tokens() { throw new RangeError("deep"); }, raw: "x", text: "x" }];
  assert.deepEqual(SafeMd.parse("x", boom), { ok: false, reason: "tree" });
});

test("a link shows the host it really goes to and flags a label that says otherwise", () => {
  assert.equal(SafeMd.linkInfo("https://evil.test/x", "https://good.test/x").mismatch, true);
  assert.equal(SafeMd.linkInfo("https://evil.test/x", "good.test").mismatch, true);
  assert.equal(SafeMd.linkInfo("https://good.test/x", "https://good.test/x").mismatch, false);
  assert.equal(SafeMd.linkInfo("https://good.test/x", "the docs").mismatch, false);
  const at = SafeMd.linkInfo("https://good.test@evil.test/x", "https://good.test");
  assert.equal(at.host, "evil.test");
  assert.equal(at.mismatch, true);
  assert.equal(at.userinfo, true);
  const idn = SafeMd.linkInfo("https://xn--pple-43d.test/", "apple.test");
  assert.equal(idn.idn, true);
  assert.equal(idn.mismatch, true);
  assert.equal(SafeMd.linkInfo("https://münchen.test/", "x").idn, true);
});

test("images are never loaded: the tree holds the alt text and the host, no address to fetch", () => {
  const tree = parse("![tracking pixel](https://evil.test/p.gif?id=1) and ![](data:image/svg+xml;base64,PHN2Zz4=)");
  allowed(tree);
  const imgs = [];
  walk(tree.blocks, (n) => { if (n.t === "img") imgs.push(n); });
  assert.equal(imgs.length, 2);
  assert.equal(imgs[0].alt, "tracking pixel");
  assert.equal(imgs[0].host, "evil.test");
  for (const i of imgs) assert.deepEqual(Object.keys(i).sort(), ["alt", "host", "t"]);
});

test("invisible, direction-changing and control characters are shown as markers", () => {
  const evil = "pay‮alice‬ ​‍⁦x⁩ ﻿ \u0007\u{E0041}end";
  assert.equal(SafeMd.hidden(evil).length, 10);
  const marked = SafeMd.markVisible(evil);
  assert.ok(!/[‮‬​‍⁦⁩﻿ \u0007]|\u{E0041}/u.test(marked));
  for (const m of ["⟦U+202E⟧", "⟦U+202C⟧", "⟦U+200B⟧", "⟦U+2066⟧", "⟦U+FEFF⟧", "⟦U+00A0⟧", "⟦U+0007⟧", "⟦U+E0041⟧"]) {
    assert.ok(marked.includes(m), m + " in " + marked);
  }
  assert.equal(SafeMd.markVisible("plain\ntext\twith tab and ünicode ✓"), "plain\ntext\twith tab and ünicode ✓");
  const segs = SafeMd.segments("a‮b");
  assert.deepEqual(segs, [{ s: "a" }, { m: "U+202E" }, { s: "b" }]);
  assert.equal(segs.map((x) => x.s ?? "").join(""), "ab");
});

test("hidden() reports each distinct character once with its count", () => {
  assert.deepEqual(SafeMd.hidden("​​x‮"), [{ cp: "U+200B", n: 2 }, { cp: "U+202E", n: 1 }]);
  assert.deepEqual(SafeMd.hidden("clean"), []);
});

test("huge input is not formatted, and is refused fast", () => {
  const t0 = Date.now();
  const tree = parse("x ".repeat(3 << 20));
  assert.equal(tree.ok, false);
  assert.equal(tree.reason, "too-long");
  assert.ok(Date.now() - t0 < 200, "took " + (Date.now() - t0) + " ms");
});

test("a paragraph too long to format safely is refused instead of freezing the page", () => {
  for (const unit of ["*a ", "_a ", "**a ", "~~a "]) {
    const t0 = Date.now();
    const tree = parse(unit.repeat(2000));
    assert.equal(tree.ok, false, unit);
    assert.equal(tree.reason, "long-paragraph");
    assert.ok(Date.now() - t0 < 200, unit + " took " + (Date.now() - t0) + " ms");
  }
  // The same amount of text split into paragraphs is fine.
  assert.equal(parse(("word ".repeat(100) + "\n\n").repeat(40)).ok, true);
  // A long code fence is not a paragraph.
  assert.equal(parse("```\n" + "line\n".repeat(3000) + "```").ok, true);
});

test("deep nesting neither throws nor builds an unbounded tree", () => {
  for (const text of [">".repeat(3000) + " x", "- ".repeat(1500) + "x", "> - ".repeat(500) + "x"]) {
    const tree = parse(text);
    assert.equal(typeof tree.ok, "boolean");
    if (tree.ok) {
      let deepest = 0;
      walk(tree.blocks, (_n, d) => { deepest = Math.max(deepest, d); });
      assert.ok(deepest <= 40, "depth " + deepest);
      allowed(tree);
    } else {
      assert.ok(["too-deep", "too-long", "long-paragraph", "lexer"].includes(tree.reason), tree.reason);
    }
  }
  const moderate = parse("> ".repeat(30) + "x");
  assert.equal(moderate.ok, true);
  let deepest = 0;
  walk(moderate.blocks, (_n, d) => { deepest = Math.max(deepest, d); });
  assert.ok(deepest <= SafeMd.LIMITS.depth + 2, "depth " + deepest);
});

test("a document with very many nodes is cut and says so", () => {
  const tree = parse("- item\n".repeat(3500));
  assert.equal(tree.ok, true);
  assert.equal(tree.cut, true);
  let n = 0;
  walk(tree.blocks, () => { n++; });
  assert.ok(n <= SafeMd.LIMITS.nodes + 50, "nodes " + n);
});

test("unterminated constructs keep every character", () => {
  for (const text of ["```js\nconst a = 1;\nnever closed", "**bold never closed", "[link](http://a.test", "| a | b\n|--", "<div", "`tick", "![img"]) {
    const tree = parse(text);
    assert.equal(tree.ok, true, text);
    allowed(tree);
  }
  const fence = parse("```js\nconst a = 1;\nnever closed");
  assert.equal(fence.blocks[0].t, "code");
  assert.equal(fence.blocks[0].s, "const a = 1;\nnever closed");
});

test("a fence cannot be closed early by text inside it", () => {
  const tree = parse("````\n```\n<script>alert(1)</script>\n```\n````");
  assert.equal(tree.blocks.length, 1);
  assert.equal(tree.blocks[0].t, "code");
  assert.ok(tree.blocks[0].s.includes("<script>alert(1)</script>"));
});

test("a code language is a short word or it is dropped", () => {
  assert.equal(parse("```c++\nx\n```").blocks[0].lang, "c++");
  assert.equal(parse("```<img src=x onerror=1>\nx\n```").blocks[0].lang, "");
  assert.equal(parse("```" + "a".repeat(200) + "\nx\n```").blocks[0].lang, "");
});

test("rendering a corpus never throws", () => {
  const corpus = ["", "\0", "\u0000\u0001", "\r\n\r\n", "&amp;&lt;&#0;&#x202e;", "[a]: javascript:alert(1)\n\n[a]", "[x][y]", "* * *", "1) a\n2) b",
    "<a href=\"javascript:alert(1)\">x</a>", "[x](<javascript:alert(1)>)", "‮".repeat(5000), "|".repeat(1000), "#".repeat(5000)];
  for (const text of corpus) {
    const tree = parse(text);
    assert.equal(typeof tree.ok, "boolean");
    if (tree.ok) allowed(tree);
  }
});

test("a reference-style javascript: link is blocked too", () => {
  const tree = parse("[a]: javascript:alert(1)\n\n[a]");
  const links = [];
  walk(tree.blocks, (n) => { if (n.t === "a") links.push(n.link); });
  assert.deepEqual(links.map((l) => l.safe), [false]);
});

test("diff lines are told apart", () => {
  const lines = SafeMd.diffLines("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n ctx\n-old\n+new\n\\ No newline");
  assert.deepEqual(lines.map((l) => l.k), ["meta", "meta", "meta", "hunk", "ctx", "del", "add", "meta"]);
  assert.equal(lines.map((l) => l.s).join("\n"), "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n ctx\n-old\n+new\n\\ No newline");
  assert.equal(SafeMd.looksLikeDiff("@@ -1 +1 @@\n-a\n+b"), true);
  assert.equal(SafeMd.looksLikeDiff("just\n- a list\n+ item"), false);
});

test("json tokens cover the text exactly and tell keys from strings", () => {
  const text = '{\n  "name": "x\\"y",\n  "n": -1.5e3,\n  "ok": true,\n  "none": null,\n  "list": [1, "a"]\n}';
  const toks = SafeMd.jsonTokens(text);
  assert.equal(toks.map((t) => t.s).join(""), text);
  assert.deepEqual(toks.filter((t) => t.k === "key").map((t) => t.s), ['"name"', '"n"', '"ok"', '"none"', '"list"']);
  assert.ok(toks.some((t) => t.k === "str" && t.s === '"x\\"y"'));
  const junk = '{"a": <script>, ‮}';
  assert.equal(SafeMd.jsonTokens(junk).map((t) => t.s).join(""), junk);
});

const pending = (over) => ({
  id: "a1", tool: "mcp:ha/ha_restart", server: "ha", name: "ha_restart", summary: "ha · ha_restart",
  arguments: "", facts: [], truncated: false, rule: "mcp_default", tier: 2, ...over,
});

test("a long pull request body becomes its own markdown section, short facts stay in the table", () => {
  const body = "## What\n\n" + "words ".repeat(40) + "\n\n- one\n- two";
  const v = SafeMd.sections(pending({
    tool: "pr_create", server: "", name: "", summary: "Open PR",
    facts: [{ key: "base", value: "main" }, { key: "body", value: body }, { key: "draft", value: "true" }, { key: "title", value: "Add it" }],
  }));
  assert.deepEqual(v.sections.map((s) => [s.title, s.kind, s.text]), [["Description", "markdown", body]]);
  assert.deepEqual(v.details.map((d) => d.key), ["base", "draft", "title"]);
  assert.ok(v.chips.some((c) => c.text === "draft"));
  assert.ok(v.chips.some((c) => c.text === "tier 2"));
});

test("a short body stays a row and a commit message is text, not markdown", () => {
  const short = SafeMd.sections(pending({ tool: "pr_create", facts: [{ key: "body", value: "short" }] }));
  assert.equal(short.sections.length, 0);
  assert.deepEqual(short.details, [{ key: "body", value: "short" }]);
  const commit = SafeMd.sections(pending({ tool: "git_commit", facts: [{ key: "message", value: "fix: x\n\n# not a heading\n" + "y".repeat(200) }] }));
  assert.deepEqual(commit.sections.map((s) => [s.title, s.kind]), [["Message", "text"]]);
});

test("markdown fields are lifted out of mcp arguments by name, the exact json stays", () => {
  const args = JSON.stringify({ title: "t", body: "line one\nline two", comment: "c".repeat(200), count: 3, nested: { body: "x\ny" }, patch: "@@ -1 +1 @@\n-a\n+b" }, null, 2);
  const v = SafeMd.sections(pending({ arguments: args }));
  assert.deepEqual(v.sections.filter((s) => s.from === "argument").map((s) => [s.title, s.kind]), [["body", "markdown"], ["comment", "markdown"], ["patch", "diff"]]);
  const exact = v.sections.find((s) => s.from === "arguments");
  assert.equal(exact.text, args);
  assert.equal(exact.kind, "json");
  assert.equal(exact.collapsed, true);
});

test("arguments without a markdown field stay one open json section", () => {
  const v = SafeMd.sections(pending({ arguments: '{\n  "force": true\n}' }));
  assert.deepEqual(v.sections.map((s) => [s.title, s.kind, s.collapsed]), [["Arguments", "json", false]]);
  assert.deepEqual(v.chips.filter((c) => c.kind === "arg").map((c) => c.text), ["force: true"]);
});

test("arguments that are not valid json (cut or not an object) are shown as text", () => {
  for (const args of ['{"a": "cut off', "[1,2,3]", "plain words"]) {
    const v = SafeMd.sections(pending({ arguments: args }));
    assert.equal(v.sections.length, 1);
    assert.equal(v.sections[0].text, args);
    assert.notEqual(v.sections[0].kind, "markdown");
  }
});

test("a long fact that is not a known body stays a clipped row, never lost", () => {
  const long = "v".repeat(900);
  const v = SafeMd.sections(pending({ facts: [{ key: "policy.fact.x", value: long }] }));
  assert.deepEqual(v.details, [{ key: "policy.fact.x", value: long }]);
});

test("section text keeps hidden characters so the raw view can mark them", () => {
  const v = SafeMd.sections(pending({ tool: "pr_create", facts: [{ key: "body", value: "ok‮evil\n" + "x".repeat(200) }] }));
  assert.ok(v.sections[0].text.includes("‮"));
  assert.deepEqual(v.sections[0].hidden, [{ cp: "U+202E", n: 1 }]);
});

test("fold decides from size, never from what the text says", () => {
  assert.equal(SafeMd.shouldFold("a\n".repeat(5)), false);
  assert.equal(SafeMd.shouldFold("a\n".repeat(40)), true);
  assert.equal(SafeMd.shouldFold("a".repeat(2000)), true);
});
