// Tests for web/markdown.js. Run: node web/markdown_test.mjs
import assert from "node:assert/strict";
import { MAX_MESSAGE_CELLS, MAX_TABLE_CELLS, parse, safeHref } from "./markdown.js";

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

const BLOCKS = new Set(["para", "heading", "code", "quote", "list", "table", "hr", "note"]);
const INLINES = new Set(["text", "code", "br", "strong", "em", "del", "link"]);

// Walk the AST and check every node is of a known type and every link is http(s).
function check(blocks, d = 0) {
  assert.ok(d < 50, "AST too deep");
  for (const b of blocks) {
    assert.ok(BLOCKS.has(b.type), `unknown block ${b.type}`);
    if (b.type === "quote") check(b.children, d + 1);
    else if (b.type === "list") {
      assert.equal(b.tasks.length, b.items.length);
      b.items.forEach((it) => check(it, d + 1));
    } else if (b.type === "table") {
      for (const a of b.align) assert.ok([null, "left", "center", "right"].includes(a), `bad align ${a}`);
      for (const row of [b.head, ...b.rows]) {
        assert.equal(row.length, b.align.length, "ragged table row");
        row.forEach((cell) => checkInline(cell, d + 1));
      }
    }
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
      if (n.type === "table") return [n.head, ...n.rows].map((r) => r.map(textOf).join("|")).join("\n");
      return n.children ? textOf(n.children) : "";
    })
    .join("");
}
const links = (nodes) =>
  nodes.flatMap((n) => [
    ...(n.type === "link" ? [n] : []),
    ...(n.children ? links(n.children) : []),
    ...(n.items ? n.items.flatMap(links) : []),
    ...(n.type === "table" ? [n.head, ...n.rows].flat().flatMap(links) : []),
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

// ---------------------------------------------------------------- tables

const cellText = (row) => row.map(textOf);

test("GFM table: header, alignment, body, inline markdown in cells", () => {
  const ast = p(
    "Fields:\n\n| col | type | null | notes |\n|:----|:----:|-----:|-------|\n| `id` | **int** | no | [docs](https://e.com) |\n| name | text | yes | *shown* |\n\nafter",
  );
  assert.deepEqual(ast.map((b) => b.type), ["para", "table", "para"]);
  const t = ast[1];
  assert.deepEqual(t.align, ["left", "center", "right", null]);
  assert.deepEqual(cellText(t.head), ["col", "type", "null", "notes"]);
  assert.equal(t.rows.length, 2);
  assert.deepEqual(t.rows[0][0], [{ type: "code", text: "id" }]);
  assert.equal(t.rows[0][1][0].type, "strong");
  assert.equal(links(ast).length, 1);
  assert.equal(t.rows[1][3][0].type, "em");
});

test("table without outer pipes, and interrupting a paragraph", () => {
  const ast = p("Here:\na | b\n--- | ---\n1 | 2\n3 | 4");
  assert.deepEqual(ast.map((b) => b.type), ["para", "table"]);
  assert.deepEqual(ast[1].rows.map(cellText), [["1", "2"], ["3", "4"]]);
});

test("single-column table", () => {
  const ast = p("| a |\n| - |\n| 1 |");
  assert.equal(ast[0].type, "table");
  assert.deepEqual(ast[0].rows.map(cellText), [["1"]]);
});

test("escaped pipes stay in the cell, also in code spans", () => {
  const ast = p("| expr | means |\n|---|---|\n| `a \\| b` | a or b |\n| x \\| y | z |");
  const t = ast[0];
  assert.deepEqual(t.rows[0][0], [{ type: "code", text: "a | b" }]);
  assert.deepEqual(cellText(t.rows[1]), ["x | y", "z"]);
});

test("short rows are padded, long rows are cut", () => {
  const ast = p("| a | b | c |\n|---|---|---|\n| 1 |\n| 1 | 2 | 3 | 4 | 5 |\n|  | | |");
  assert.deepEqual(ast[0].rows.map(cellText), [
    ["1", "", ""],
    ["1", "2", "3"],
    ["", "", ""],
  ]);
});

test("table ends at a blank line, a non-row line, or another block", () => {
  let ast = p("| a |\n|---|\n| 1 |\n\n| not a table |");
  assert.deepEqual(ast.map((b) => b.type), ["table", "para"]);
  ast = p("| a |\n|---|\n| 1 |\nplain prose");
  assert.deepEqual(ast.map((b) => b.type), ["table", "para"]);
  ast = p("| a |\n|---|\n| 1 |\n# Heading");
  assert.deepEqual(ast.map((b) => b.type), ["table", "heading"]);
});

test("stray pipes in prose are not tables", () => {
  for (const src of [
    "use a | b to pipe\nthen run it",
    "a | b\n---", // header/delimiter cell counts differ
    "a | b\n| - | x |",
    "| a | b |\n| -- | -- | -- |",
    "a|b\n\n---|---", // blank line between
    "just | one | line",
    "||\n||",
    "Title\n-----",
  ]) {
    assert.ok(!p(src).some((b) => b.type === "table"), JSON.stringify(src));
  }
});

test("table inside a list item and a quote", () => {
  assert.equal(p("- item\n\n  | a |\n  |---|\n  | 1 |")[0].items[0][1].type, "table");
  assert.equal(p("> | a |\n> |---|\n> | 1 |")[0].children[0].type, "table");
});

test("hostile table cells are text, links stay http(s)", () => {
  const src =
    '| <script>alert(1)</script> | [x](javascript:alert(1)) |\n|---|---|\n| <img src=x onerror=alert(1)> | <a href="javascript:alert(1)">y</a> |\n| [ok](https://e.com) | javascript:alert(1) |';
  const ast = p(src);
  const t = ast[0];
  assert.equal(t.type, "table");
  assert.deepEqual(cellText(t.head), ["<script>alert(1)</script>", "[x](javascript:alert(1))"]);
  assert.deepEqual(cellText(t.rows[0]), ["<img src=x onerror=alert(1)>", '<a href="javascript:alert(1)">y</a>']);
  assert.deepEqual(links(ast).map((l) => l.href), ["https://e.com/"]);
});

test("enormous tables are capped and stay fast", () => {
  const cols = 64;
  const head = "|" + " h |".repeat(cols);
  const delim = "|" + "---|".repeat(cols);
  const row = "|" + " **x** |".repeat(cols);
  let t0 = performance.now();
  let ast = p([head, delim, ...Array(5000).fill(row)].join("\n"));
  assert.ok(performance.now() - t0 < 1500, "5000x64 table too slow");
  assert.equal(ast[0].type, "table");
  assert.equal(ast[0].align.length, cols);
  assert.ok(ast[0].rows.length <= 500, "rows not capped");
  // Too many columns: not a table, just text.
  ast = p(["|" + " h |".repeat(200), "|" + "-|".repeat(200), "|" + " x |".repeat(200)].join("\n"));
  assert.ok(!ast.some((b) => b.type === "table"));
  // One very wide body row under a narrow header is cut to the header.
  t0 = performance.now();
  ast = p("| a | b |\n|---|---|\n" + "| x ".repeat(100_000) + "|");
  assert.ok(performance.now() - t0 < 1500, "wide row too slow");
  assert.equal(ast[0].rows[0].length, 2);
});

// ---------------------------------------------------------------- GFM inline extras

test("strikethrough", () => {
  const [para] = p("this is ~~gone~~ now");
  assert.deepEqual(para.children.map((n) => n.type), ["text", "del", "text"]);
  assert.equal(textOf(para.children[1].children), "gone");
});

test("strikethrough nests with bold and italic", () => {
  let [para] = p("~~**bold** and *it*~~");
  assert.equal(para.children[0].type, "del");
  assert.deepEqual(para.children[0].children.map((n) => n.type), ["strong", "text", "em"]);
  [para] = p("**~~both~~**");
  assert.equal(para.children[0].type, "strong");
  assert.equal(para.children[0].children[0].type, "del");
});

test("strikethrough inside table cells", () => {
  const t = p("| a |\n|---|\n| ~~old~~ new |")[0];
  assert.equal(t.rows[0][0][0].type, "del");
});

test("unmatched or single tildes stay literal", () => {
  for (const src of ["takes ~5 min", "~one~", "~~open only", "a ~~ b ~~ c", "x ~~~three~~~", "x~y~z", "~~ spaced~~"]) {
    const [para] = p(src);
    assert.ok(!para.children.some((n) => n.type === "del"), src);
    assert.equal(textOf(para.children), src);
  }
});

test("tildes in inline code stay literal", () => {
  const [para] = p("run `~~x~~` please");
  assert.deepEqual(para.children[1], { type: "code", text: "~~x~~" });
  assert.ok(!para.children.some((n) => n.type === "del"));
});

test("task list items", () => {
  const ast = p("- [x] done\n- [ ] todo\n- [X] also done\n- plain\n- [y] not a task");
  assert.deepEqual(ast[0].tasks, [true, false, true, null, null]);
  assert.equal(textOf(ast[0].items[0]), "done");
  assert.equal(textOf(ast[0].items[4]), "[y] not a task");
  assert.deepEqual(p("1. [ ] first")[0].tasks, [false]);
});

test("bare and <angle> autolinks", () => {
  const ast = p(
    "see https://example.com/a?b=1, or (http://e.org/x_(y)) and <https://z.w/p>. Not: xhttps://no.pe, " +
      "[x](javascript:alert(1)), https://, <javascript:alert(1)>",
  );
  assert.deepEqual(
    links(ast).map((l) => [l.href, textOf(l.children)]),
    [
      ["https://example.com/a?b=1", "https://example.com/a?b=1"],
      ["http://e.org/x_(y)", "http://e.org/x_(y)"],
      ["https://z.w/p", "https://z.w/p"],
    ],
  );
  assert.equal(textOf(ast[0].children).includes("[x](javascript:alert(1))"), true);
});

test("autolinks inside emphasis and link text", () => {
  assert.equal(links(p("**https://e.com**"))[0].href, "https://e.com/");
  // No link inside a link label.
  const ast = p("[https://a.b](https://c.d)");
  assert.equal(links(ast).length, 1);
  assert.equal(links(ast)[0].href, "https://c.d/");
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
    pipes: "|".repeat(n),
    pipeLines: "| a | b |\n".repeat(n / 10),
    fakeDelims: "a|b\n-|-|-\n".repeat(n / 10),
    tableRows: "|a|\n|-|\n" + "|x\n".repeat(n / 3),
    tildes: "~~a ".repeat(n / 4),
    tildeRuns: "~".repeat(n),
    urls: "https://e.com/".repeat(n / 14),
    urlParens: "https://e.com/" + ")".repeat(n),
    badUrls: "http://%".repeat(n / 8),
    angleUrls: "<https://".repeat(n / 9),
    taskItems: "- [ ] x\n".repeat(n / 8),
  };
  for (const [name, s] of Object.entries(inputs)) {
    const t0 = performance.now();
    p(s);
    const ms = performance.now() - t0;
    assert.ok(ms < 1500, `${name} took ${ms.toFixed(0)}ms`);
  }
});

// ---------------------------------------------------------------- DoS (audit #7)

// Table cells across a parsed message, at any nesting depth.
function cellCount(blocks) {
  let n = 0;
  for (const b of blocks) {
    if (b.type === "table") n += b.align.length * (b.rows.length + 1);
    if (b.type === "quote") n += cellCount(b.children);
    if (b.type === "list") for (const it of b.items) n += cellCount(it);
  }
  return n;
}

// Audit PoC: 64-column headers followed by "|" rows that padding would turn
// into 64 cells each (~5.2M DOM nodes before the cap).
const pipeTablePoC = (len) => {
  const head = "|".repeat(65) + "\n" + Array(64).fill("-").join("|") + "\n";
  const unit = head + "|\n".repeat(500);
  return unit.repeat(Math.ceil(len / unit.length)).slice(0, len);
};
// Audit PoC: backtick runs of every length 1, 2, 3, ... (no run ever closes).
const tickRunsPoC = (len) => {
  let s = "";
  for (let n = 1; s.length < len; n++) s += "`".repeat(n) + " a ";
  return s;
};
const timed = (fn) => {
  const t0 = performance.now();
  const out = fn();
  return [out, performance.now() - t0];
};
const MiB8 = 8 << 20;
const budgetFor = (len) => 300 * (len / 190_000); // 300 ms per 190 KB

test("table cells are capped per table and per message", () => {
  for (const len of [190_000, MiB8]) {
    const [ast, ms] = timed(() => p(pipeTablePoC(len)));
    assert.ok(ms < budgetFor(len), `table PoC (${len} chars) took ${ms.toFixed(0)}ms`);
    assert.ok(cellCount(ast) <= MAX_MESSAGE_CELLS, `${cellCount(ast)} cells`);
    for (const b of ast) if (b.type === "table") assert.ok(b.align.length * (b.rows.length + 1) <= MAX_TABLE_CELLS);
    // The cut-off rest is still there, as text, after a note.
    assert.ok(ast.some((b) => b.type === "note"));
    assert.ok(ast.some((b) => b.type === "code" && b.text.startsWith("|")));
  }
});

test("a table over the cap keeps its first rows and shows the rest as text", () => {
  const rows = 100;
  const src = "| a | b | c | d | e | f | g | h | i | j | k | l | m | n | o | p | q | r | s | t | u | v | w | x | y |\n" +
    Array(25).fill("-").join("|") + "\n" +
    Array.from({ length: rows * 2 }, (_, k) => `| r${k} |`).join("\n") + "\n\nafter";
  const ast = p(src);
  assert.deepEqual(ast.map((b) => b.type), ["table", "note", "code", "para"]);
  const t = ast[0];
  assert.equal(t.align.length * (t.rows.length + 1), MAX_TABLE_CELLS);
  assert.match(ast[1].text, new RegExp(`remaining ${rows * 2 - t.rows.length} rows`));
  assert.equal(ast[2].text.split("\n")[0], `| r${t.rows.length} |`);
  assert.equal(ast[2].text.split("\n").length, rows * 2 - t.rows.length);
});

test("tables past the per-message cell budget are shown as text", () => {
  // Each table: 64 columns x 39 rows = 2,496 cells, so two fit and the third doesn't.
  const table = "|" + "x|".repeat(64) + "\n" + Array(64).fill("-").join("|") + "\n" + "|y|\n".repeat(38);
  const ast = p([table, table, table].join("\n"));
  assert.deepEqual(ast.map((b) => b.type), ["table", "table", "note", "code"]);
  assert.ok(cellCount(ast) <= MAX_MESSAGE_CELLS);
  assert.equal(ast[3].text.split("\n").length, 40);
  // Budget is shared with tables nested in quotes and lists.
  const quoted = table.replace(/^/gm, "> ");
  assert.ok(cellCount(p([table, quoted, table].join("\n\n"))) <= MAX_MESSAGE_CELLS);
});

test("code spans: crafted backtick runs parse in linear time", () => {
  for (const len of [190_000, MiB8]) {
    const s = tickRunsPoC(len);
    const [ast, ms] = timed(() => p(s));
    assert.ok(ms < budgetFor(len), `backtick PoC (${len} chars) took ${ms.toFixed(0)}ms`);
    assert.equal(textOf(ast[0].children), s.trim()); // nothing matched: all literal
  }
  // Runs of equal length still pair up, skipping longer and shorter runs.
  assert.deepEqual(p("`a`` ``` `` b` c `")[0].children, [
    { type: "code", text: "a`` ``` `` b" },
    { type: "text", text: " c `" },
  ]);
  assert.deepEqual(p("``x`y`` `z`")[0].children, [
    { type: "code", text: "x`y" },
    { type: "text", text: " " },
    { type: "code", text: "z" },
  ]);
});

if (failed) {
  console.log(`${failed} test(s) failed`);
  process.exit(1);
}
console.log("ok  web/markdown.js");
