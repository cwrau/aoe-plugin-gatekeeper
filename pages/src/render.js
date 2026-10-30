// The pure half of the approvals page: agent-controlled text goes in, a tree of
// plain objects comes out. The page turns that tree into elements with
// textContent only, so nothing in here can produce markup. It also runs under
// node (see render.test.js), which is how the hostile cases are tested.
//
// Markdown is split into tokens by marked's lexer (the only part of marked that
// is used; the HTML-producing entry point is never called) and every token is copied into one of
// a fixed set of node types. Raw HTML, images and unsafe links never become
// anything but visible text.
var SafeMd = (function () {
  "use strict";

  var LIMITS = {
    // Markdown is only formatted up to this many characters.
    formatChars: 24 * 1024,
    // marked's inline rules are quadratic on a long unbroken paragraph, so a run
    // of lines that long is shown as exact text instead of being formatted.
    runChars: 3 * 1024,
    depth: 12,
    nodes: 4000,
    foldLines: 14,
    foldChars: 1500,
  };

  // ---- invisible characters

  var SPACES = /^[   -   　]$/;
  var HIDDEN = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]$/u;

  // hiddenAt says whether the character at text[i] is one a reader cannot see or
  // cannot tell from a space. Newline, tab and CRLF are ordinary text.
  function hiddenAt(ch, next) {
    if (ch === "\n" || ch === "\t") return false;
    if (ch === "\r") return next !== "\n";
    return SPACES.test(ch) || HIDDEN.test(ch);
  }

  function codePoint(ch) {
    return "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
  }

  // segments splits text into plain runs ({s}) and hidden characters ({m: "U+202E"}).
  function segments(text) {
    var out = [];
    var run = "";
    var chars = Array.from(String(text));
    for (var i = 0; i < chars.length; i++) {
      if (hiddenAt(chars[i], chars[i + 1])) {
        if (run) out.push({ s: run });
        run = "";
        out.push({ m: codePoint(chars[i]) });
      } else {
        run += chars[i];
      }
    }
    if (run) out.push({ s: run });
    return out;
  }

  // markVisible is text with every hidden character spelled out.
  function markVisible(text) {
    return segments(text).map(function (g) { return g.m ? "⟦" + g.m + "⟧" : g.s; }).join("");
  }

  // hidden lists each distinct hidden character with how often it occurs.
  function hidden(text) {
    var seen = new Map();
    segments(text).forEach(function (g) { if (g.m) seen.set(g.m, (seen.get(g.m) || 0) + 1); });
    return Array.from(seen, function (e) { return { cp: e[0], n: e[1] }; });
  }

  // ---- links

  var SAFE_SCHEMES = ["http", "https", "mailto"];

  function plainHost(h) {
    return String(h).toLowerCase().replace(/^www\./, "");
  }

  // linkInfo says where a link really goes. Links are never followed from the
  // page: it shows this instead.
  function linkInfo(href, label) {
    var out = { safe: false, href: String(href || ""), host: "", why: "" };
    var u;
    try {
      u = new URL(out.href);
    } catch (e) {
      out.why = "not an absolute link";
      return out;
    }
    var scheme = u.protocol.slice(0, -1).toLowerCase();
    out.scheme = scheme;
    out.full = u.href;
    if (SAFE_SCHEMES.indexOf(scheme) < 0) {
      out.why = "blocked " + scheme + ": link";
      return out;
    }
    var host = u.hostname;
    if (scheme === "mailto") {
      try {
        host = decodeURIComponent(u.pathname.split("?")[0]);
      } catch (e) {
        out.why = "malformed mailto: link";
        return out;
      }
    }
    out.safe = true;
    out.host = host;
    out.idn = out.host.indexOf("xn--") >= 0;
    out.userinfo = !!(u.username || u.password);
    out.mismatch = false;
    var shown = String(label || "").trim();
    if (/^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(?![\w.-])/i.test(shown) && scheme !== "mailto") {
      try {
        var lh = new URL(/^https?:\/\//i.test(shown) ? shown : "http://" + shown).hostname;
        out.mismatch = plainHost(lh) !== plainHost(out.host);
      } catch (e) {
        out.mismatch = true;
      }
    }
    return out;
  }

  function hostOf(href) {
    try {
      return new URL(String(href)).hostname;
    } catch (e) {
      return "";
    }
  }

  // ---- markdown to a tree

  // longRun is true when some run of lines that marked would lex as one
  // paragraph is longer than LIMITS.runChars. Fences, blank lines and lines that
  // start a list item, a heading or a table row end a run.
  function longRun(text) {
    var run = 0;
    var fence = null;
    var lines = text.split("\n");
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      var m = /^ {0,3}(`{3,}(?![^\n]*`)|~{3,})/.exec(line);
      if (fence) {
        if (new RegExp("^ {0,3}\\" + fence[0] + "{" + fence.length + ",} *$").test(line)) fence = null;
        continue;
      }
      if (m) {
        fence = m[1];
        run = 0;
        continue;
      }
      if (/^\s*$/.test(line) || /^ {0,3}([-*+]|\d{1,9}[.)])[ \t]/.test(line) || /^ {0,3}(#|\|)/.test(line)) run = 0;
      run += line.length + 1;
      if (run > LIMITS.runChars) return true;
    }
    return false;
  }

  function cleanLang(lang) {
    var word = String(lang || "").split(/\s/)[0];
    return /^[\w+#.-]{1,20}$/.test(word) ? word : "";
  }

  function inlines(tokens, depth, ctx) {
    var out = [];
    for (var i = 0; i < (tokens || []).length; i++) {
      var t = tokens[i];
      if (++ctx.nodes > LIMITS.nodes) {
        ctx.cut = true;
        break;
      }
      switch (t.type) {
        case "text":
        case "escape":
          out.push({ t: "s", s: String(t.text) });
          break;
        case "strong":
        case "em":
        case "del":
          out.push(depth >= LIMITS.depth
            ? { t: "s", s: String(t.text) }
            : { t: t.type === "strong" ? "b" : t.type === "em" ? "i" : "del", c: inlines(t.tokens, depth + 1, ctx) });
          break;
        case "codespan":
          out.push({ t: "code", s: String(t.text) });
          break;
        case "br":
          out.push({ t: "br" });
          break;
        case "link":
          out.push({ t: "a", c: depth >= LIMITS.depth ? [{ t: "s", s: String(t.text) }] : inlines(t.tokens, depth + 1, ctx), link: linkInfo(t.href, t.text) });
          break;
        case "image":
          out.push({ t: "img", alt: String(t.text || ""), host: hostOf(t.href) });
          break;
        case "checkbox":
          break;
        default:
          // Inline html, and anything this version of the lexer adds, is shown as
          // the text it is.
          out.push({ t: "lit", s: String(t.raw != null ? t.raw : t.text != null ? t.text : "") });
      }
    }
    return out;
  }

  function blocks(tokens, depth, ctx) {
    var out = [];
    for (var i = 0; i < (tokens || []).length; i++) {
      var t = tokens[i];
      if (t.type === "space" || t.type === "def" || t.type === "checkbox") continue;
      if (++ctx.nodes > LIMITS.nodes) {
        ctx.cut = true;
        break;
      }
      if (depth > LIMITS.depth) {
        out.push({ t: "lit", s: String(t.raw || t.text || "") });
        continue;
      }
      switch (t.type) {
        case "heading":
          out.push({ t: "h", n: Math.min(6, Math.max(1, t.depth | 0)), c: inlines(t.tokens, depth + 1, ctx) });
          break;
        case "paragraph":
        case "text":
          out.push({ t: "p", c: t.tokens ? inlines(t.tokens, depth + 1, ctx) : [{ t: "s", s: String(t.text) }] });
          break;
        case "code":
          out.push({ t: "code", lang: cleanLang(t.lang), s: String(t.text) });
          break;
        case "blockquote":
          out.push({ t: "quote", c: blocks(t.tokens, depth + 1, ctx) });
          break;
        case "list":
          out.push({
            t: "list",
            ordered: !!t.ordered,
            start: typeof t.start === "number" ? t.start : 1,
            items: t.items.map(function (it) {
              return { task: it.task ? !!it.checked : null, c: blocks(it.tokens, depth + 1, ctx) };
            }),
          });
          break;
        case "table":
          out.push({
            t: "table",
            head: t.header.map(function (c) { return inlines(c.tokens, depth + 1, ctx); }),
            rows: t.rows.map(function (r) { return r.map(function (c) { return inlines(c.tokens, depth + 1, ctx); }); }),
          });
          break;
        case "hr":
          out.push({ t: "hr" });
          break;
        default:
          out.push({ t: "lit", s: String(t.raw != null ? t.raw : t.text != null ? t.text : "").replace(/\n+$/, "") });
      }
    }
    return out;
  }

  // parse turns markdown into a tree, or says why it will not: {ok: false,
  // reason}. The caller then shows the exact text.
  function parse(text, lexer) {
    text = String(text);
    if (text.length > LIMITS.formatChars) return { ok: false, reason: "too-long" };
    if (longRun(text)) return { ok: false, reason: "long-paragraph" };
    var tokens;
    try {
      tokens = lexer(text);
    } catch (e) {
      return { ok: false, reason: "lexer" };
    }
    var ctx = { nodes: 0, cut: false };
    var tree;
    try {
      tree = blocks(tokens, 0, ctx);
    } catch (e) {
      return { ok: false, reason: "tree" };
    }
    return { ok: true, blocks: tree, cut: ctx.cut };
  }

  // ---- diffs and json

  function looksLikeDiff(text) {
    var lines = text.split("\n");
    var hunk = lines.some(function (l) { return /^@@ -\d/.test(l); });
    var changed = lines.some(function (l) { return /^[+-]/.test(l); });
    var headers = lines.some(function (l) { return /^--- /.test(l); }) && lines.some(function (l) { return /^\+\+\+ /.test(l); });
    return (hunk && changed) || headers || /^diff --git /.test(text);
  }

  function diffLines(text) {
    return text.split("\n").map(function (s) {
      var k = "ctx";
      if (/^(diff |index |--- |\+\+\+ |\\ |new file|deleted file|similarity|rename |old mode|new mode)/.test(s)) k = "meta";
      else if (s.indexOf("@@") === 0) k = "hunk";
      else if (s[0] === "+") k = "add";
      else if (s[0] === "-") k = "del";
      return { k: k, s: s };
    });
  }

  // jsonTokens colours JSON without parsing it, so cut or broken text still
  // shows every character. The tokens always concatenate back to the input.
  function jsonTokens(text) {
    var re = /"(?:[^"\\\n]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null|[{}[\],:]|\s+|[^\s]/y;
    var out = [];
    var m;
    while (re.lastIndex < text.length && (m = re.exec(text)) !== null) {
      var s = m[0];
      var k;
      if (s[0] === '"' && s.length > 1 && s[s.length - 1] === '"') k = /^\s*:/.test(text.slice(re.lastIndex)) ? "key" : "str";
      else if (/^-?\d/.test(s)) k = "num";
      else if (/^(true|false|null)$/.test(s)) k = "lit";
      else if (/^\s+$/.test(s)) k = "ws";
      else k = "p";
      out.push({ k: k, s: s });
    }
    return out;
  }

  // ---- what an approval shows

  // A fact or a top-level argument with one of these names is lifted into a
  // section of its own once it is long or has several lines.
  var FACT_FIELDS = {
    body: ["Description", "markdown"], description: ["Description", "markdown"], message: ["Message", "text"],
    comment: ["Comment", "markdown"], summary: ["Summary", "markdown"],
  };
  var ARG_FIELDS = ["body", "description", "comment", "message", "text", "content", "summary", "markdown", "notes", "patch", "diff"];
  var FLAG_FACTS = ["draft", "force", "protected"];

  function substantial(v) {
    return typeof v === "string" && (v.length > 120 || v.indexOf("\n") >= 0);
  }

  function section(id, title, kind, text, from, collapsed) {
    var lines = text === "" ? 0 : text.split("\n").length;
    return { id: id, title: title, kind: kind, text: text, from: from, collapsed: !!collapsed, hidden: hidden(text), lines: lines, bytes: text.length };
  }

  function tierTone(tier) {
    return tier >= 3 ? "danger" : tier === 2 ? "warn" : "info";
  }

  // sections is what the page shows for one pending approval: chips, a table of
  // the short facts, and the long texts as sections of their own. Nothing is
  // dropped; whatever is lifted out of the table is shown whole as a section.
  function sections(p) {
    var chips = [];
    if (p.tier) chips.push({ text: "tier " + p.tier, tone: tierTone(p.tier), kind: "tier" });
    if (p.rule) chips.push({ text: "rule: " + p.rule, tone: "info", kind: "rule" });
    var details = [];
    var out = [];
    (p.facts || []).forEach(function (f) {
      if (FLAG_FACTS.indexOf(f.key) >= 0 && f.value === "true") chips.push({ text: f.key, tone: "warn", kind: "flag" });
      var lift = Object.prototype.hasOwnProperty.call(FACT_FIELDS, f.key) ? FACT_FIELDS[f.key] : null;
      if (lift && substantial(f.value)) out.push(section("fact-" + f.key, lift[0], lift[1], f.value, "fact", false));
      else details.push({ key: f.key, value: f.value });
    });
    if (p.arguments) {
      var parsed;
      try {
        parsed = JSON.parse(p.arguments);
      } catch (e) {
        parsed = undefined;
      }
      var isObject = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed);
      var lifted = 0;
      if (isObject) {
        Object.keys(parsed).forEach(function (k) {
          var v = parsed[k];
          if (ARG_FIELDS.indexOf(k) >= 0 && substantial(v)) {
            var kind = k === "patch" || k === "diff" ? "diff" : "markdown";
            out.push(section("arg-" + k, k, kind, v, "argument", false));
            lifted++;
          } else if (chips.filter(function (c) { return c.kind === "arg"; }).length < 6 && (typeof v === "boolean" || typeof v === "number" || (typeof v === "string" && v.length <= 40 && v.indexOf("\n") < 0))) {
            chips.push({ text: k + ": " + v, tone: "", kind: "arg" });
          }
        });
      }
      out.push(section("arguments", lifted ? "Arguments (exact JSON)" : "Arguments", parsed === undefined ? "text" : "json", p.arguments, "arguments", lifted > 0));
    }
    return { chips: chips, details: details, sections: out };
  }

  function shouldFold(text) {
    return text.length > LIMITS.foldChars || text.split("\n").length > LIMITS.foldLines;
  }

  return {
    LIMITS: LIMITS,
    segments: segments,
    markVisible: markVisible,
    hidden: hidden,
    linkInfo: linkInfo,
    parse: parse,
    looksLikeDiff: looksLikeDiff,
    diffLines: diffLines,
    jsonTokens: jsonTokens,
    sections: sections,
    shouldFold: shouldFold,
  };
})();

if (typeof module === "object" && module.exports) module.exports = SafeMd;
