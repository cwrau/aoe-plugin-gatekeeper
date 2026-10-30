# Vendored code

- `marked.umd.js`: marked 18.0.14 (MIT, see `marked.LICENSE`), the unmodified
  `lib/marked.umd.js` of the npm package. Only its lexer is used: the page never
  calls `marked.parse`, so no HTML string is ever built from agent text. The
  generator inlines it into `approvals.html`; `SHA256SUMS` pins the bytes and a
  test fails when the file or its inlined copy differ.
