// Tests for web/markdown.js. Run: node web/markdown_test.mjs
import assert from "node:assert/strict";
import { parse, safeHref } from "./markdown.js";

let failed = 0;
function test(name, fn) {
  try {
    fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failed++;
    console.log(`FAIL ${name}\n${err.stack}`);
  }
}

const BLOCKS = new Set(["para", "heading", "code", "quote", "list", "hr"]);
const INLINES = new Set(["text", "code", "br", "strong", "em", "link"]);

// Walk the AST and check every node is of a known type and every link is http(s).
function check(blocks, d = 0) {
  assert.ok(d < 50, "AST too deep");
  for (const b of blocks) {
    assert.ok(BLOCKS.has(b.type), `unknown block ${b.type}`);
    if (b.type === "quote") check(b.children, d + 1);
    else if (b.type === "list") b.items.forEach((it) => check(it, d + 1));
    else if (b.children) checkInline(b.children, d + 1);
  }
}
function checkInline(nodes, d) {
  assert.ok(d < 50, "AST too deep");
  for (const n of nodes) {
    assert.ok(INLINES.has(n.type), `unknown inline ${n.type}`);
    if (n.type === "link") assert.match(n.href, /^https?:\/\//);
    if (n.children) checkInline(n.children, d + 1);
  }
}

// Concatenate all text a user would see.
function textOf(nodes) {
  return nodes
    .map((n) => {
      if (n.type === "text" || n.type === "code") return n.text;
      if (n.type === "br") return "\n";
      if (n.type === "list") return n.items.map(textOf).join("\n");
      return n.children ? textOf(n.children) : "";
    })
    .join("");
}
const links = (nodes) =>
  nodes.flatMap((n) => [
    ...(n.type === "link" ? [n] : []),
    ...(n.children ? links(n.children) : []),
    ...(n.items ? n.items.flatMap(links) : []),
  ]);
const p = (text) => {
  const ast = parse(text);
  check(ast);
  return ast;
};

test("paragraphs and line breaks", () => {
  const ast = p("one\ntwo\n\nthree");
  assert.equal(ast.length, 2);
  assert.deepEqual(ast[0].children.map((n) => n.type), ["text", "br", "text"]);
  assert.equal(textOf(ast[1].children), "three");
});

test("headings h1..h3, deeper clamped, #tag is not a heading", () => {
  const ast = p("# One\n## Two ##\n### Three\n#### Four\n#nope");
  assert.deepEqual(ast.slice(0, 4).map((b) => [b.type, b.level, textOf(b.children)]), [
    ["heading", 1, "One"],
    ["heading", 2, "Two"],
    ["heading", 3, "Three"],
    ["heading", 3, "Four"],
  ]);
  assert.equal(ast[4].type, "para");
});

test("fenced code with language, contents verbatim", () => {
  const ast = p("before\n```go\nfunc main() { *x* <b> }\n\n```\nafter");
  assert.deepEqual(ast[1], { type: "code", lang: "go", text: "func main() { *x* <b> }\n" });
  assert.equal(ast[2].type, "para");
});

test("hostile fence language is dropped", () => {
  const ast = p('```"><script>alert(1)</script>\nx\n```');
  assert.equal(ast[0].type, "code");
  assert.equal(ast[0].lang, "");
});

test("unterminated fence runs to end", () => {
  const ast = p("text\n```\ncode\nmore");
  assert.deepEqual(ast[1], { type: "code", lang: "", text: "code\nmore" });
});

test("tilde fences and longer closers", () => {
  assert.deepEqual(p("~~~\na\n~~~~")[0], { type: "code", lang: "", text: "a" });
  assert.deepEqual(p("````\n```\n````")[0], { type: "code", lang: "", text: "```" });
});

test("inline code, bold, italic", () => {
  const [para] = p("use `x *y*` and **bold** and *it* and _it_ but snake_case_name");
  const types = para.children.map((n) => n.type);
  assert.deepEqual(types, ["text", "code", "text", "strong", "text", "em", "text", "em", "text"]);
  assert.equal(para.children[1].text, "x *y*");
  assert.equal(para.children.at(-1).text, " but snake_case_name");
});

test("double backtick code spans", () => {
  const [para] = p("``a ` b``");
  assert.deepEqual(para.children, [{ type: "code", text: "a ` b" }]);
});

test("unmatched delimiters stay literal", () => {
  assert.equal(textOf(p("2 * 3 = 6 and `oops and **half")[0].children), "2 * 3 = 6 and `oops and **half");
});

test("backslash escapes", () => {
  assert.equal(textOf(p("\\*not em\\*")[0].children), "*not em*");
  assert.equal(p("\\*not em\\*")[0].children.length, 1);
});

test("unordered, ordered, nested lists", () => {
  const ast = p("- a\n- **b**\n  - c\n\n3. x\n4. y");
  assert.equal(ast[0].type, "list");
  assert.equal(ast[0].ordered, false);
  assert.equal(ast[0].items.length, 2);
  assert.equal(ast[0].items[1][1].type, "list");
  assert.equal(ast[1].type, "list");
  assert.equal(ast[1].ordered, true);
  assert.equal(ast[1].start, 3);
  assert.equal(ast[1].items.length, 2);
});

test("list interrupts a paragraph", () => {
  const ast = p("Steps:\n1. one\n2. two");
  assert.deepEqual(ast.map((b) => b.type), ["para", "list"]);
});

test("blockquote, nested", () => {
  const ast = p("> quoted **b**\n> > deeper\n\nafter");
  assert.equal(ast[0].type, "quote");
  assert.equal(ast[0].children[1].type, "quote");
  assert.equal(ast[1].type, "para");
});

test("horizontal rule", () => {
  assert.deepEqual(p("a\n\n---\n\nb").map((b) => b.type), ["para", "hr", "para"]);
});

test("http(s) links", () => {
  const ast = p("see [the docs](https://example.com/a?b=1) or [x](http://e.org)");
  assert.deepEqual(
    links(ast).map((l) => [l.href, textOf(l.children)]),
    [
      ["https://example.com/a?b=1", "the docs"],
      ["http://e.org/", "x"],
    ],
  );
});

test("raw HTML is text, never markup", () => {
  const src = '<script>alert(1)</script><img src=x onerror=alert(1)> <a href="javascript:alert(1)">x</a>';
  const ast = p(src);
  assert.equal(textOf(ast[0].children), src);
  assert.equal(links(ast).length, 0);
});

test("HTML entities are not decoded", () => {
  const ast = p("&lt;script&gt; &amp; &#106;avascript:");
  assert.equal(textOf(ast[0].children), "&lt;script&gt; &amp; &#106;avascript:");
});

test("dangerous link schemes render as plain text", () => {
  for (const url of [
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox",
    "file:///etc/passwd",
    "//evil.example",
    "/relative",
    "&#106;avascript:alert(1)",
  ]) {
    const src = `[x](${url})`;
    const ast = p(src);
    assert.equal(links(ast).length, 0, url);
  }
  // The whole construct is shown as typed.
  assert.equal(textOf(p("[x](javascript:alert(1))")[0].children), "[x](javascript:alert(1))");
});

test("safeHref", () => {
  assert.equal(safeHref("https://a.b/c"), "https://a.b/c");
  assert.equal(safeHref("javascript:alert(1)"), null);
  assert.equal(safeHref("not a url"), null);
});

test("links inside link text are not nested", () => {
  const ast = p("[a [b](https://x.y) c](https://z.w)");
  assert.equal(links(ast).length, 1);
});

test("odd inputs do not throw", () => {
  for (const s of ["", "\n\n", "#", "```", "> ", "- ", "1.", "*", "**", "[", "[](", "[]()", "`", "\r\n\r\n", null, undefined]) {
    p(s);
  }
});

test("large and pathological inputs stay fast", () => {
  const n = 200_000;
  const inputs = {
    stars: "*".repeat(n),
    underscores: "_a".repeat(n / 2),
    backticks: "`a".repeat(n / 2),
    mixedTicks: "``a`".repeat(n / 4),
    brackets: "[".repeat(n) + "](https://x.y)",
    bracketPairs: "[a](".repeat(n / 4),
    closers: "]".repeat(n),
    quotes: ">".repeat(n),
    nestedQuotes: Array.from({ length: 2000 }, (_, i) => ">".repeat(i % 50) + " x").join("\n"),
    lists: Array.from({ length: 20_000 }, (_, i) => " ".repeat(i % 40) + "- x").join("\n"),
    fences: "```\n".repeat(n / 4),
    headings: "# ".repeat(n / 2),
    emNest: "*a ".repeat(n / 3) + "b*".repeat(n / 3),
    links: "[x](https://e.com) ".repeat(n / 20),
    spaces: " ".repeat(n) + "#",
    lines: "a\n".repeat(n / 2),
  };
  for (const [name, s] of Object.entries(inputs)) {
    const t0 = performance.now();
    p(s);
    const ms = performance.now() - t0;
    assert.ok(ms < 1500, `${name} took ${ms.toFixed(0)}ms`);
  }
});

if (failed) {
  console.log(`${failed} test(s) failed`);
  process.exit(1);
}
console.log("ok  web/markdown.js");
