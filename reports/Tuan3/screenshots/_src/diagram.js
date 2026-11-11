// Thư viện vẽ sơ đồ khối đơn giản bằng SVG cho slide (khung 1600 × 900, 16:9).
// Mỗi file *.html gọi các hàm dưới đây; render.py chụp thành PNG.
const SVG_NS = "http://www.w3.org/2000/svg";
const C = {
  navy: "#1e3a5f", blue: "#2563eb", green: "#15803d", red: "#c0392b", gray: "#5b6472",
  text: "#1c2430", line: "#d5dbe3",
  fill: { client: "#f1f3f6", nginx: "#e3edfd", api: "#1e3a5f", db: "#e5f4ea", red: "#fdecea", green: "#e5f4ea", note: "#fff4e0" },
};

const svg = document.querySelector("svg");
svg.setAttribute("viewBox", `0 0 ${svg.getAttribute("width")} ${svg.getAttribute("height")}`);
svg.innerHTML = `<defs>
  <marker id="m-navy" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="${C.navy}"/></marker>
  <marker id="m-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="${C.green}"/></marker>
  <marker id="m-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="${C.red}"/></marker>
  <marker id="m-gray" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="${C.gray}"/></marker>
</defs>`;

function node(tag, attrs, content) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined) e.setAttribute(k, v);
  if (content !== undefined) e.textContent = content;
  svg.appendChild(e);
  return e;
}

/** Chữ nhiều dòng: lines là mảng chuỗi, căn giữa theo (x, y) của dòng đầu. */
function text(x, y, lines, { size = 22, weight = 400, color = C.text, anchor = "middle", gap = 1.3, mono = false } = {}) {
  const arr = Array.isArray(lines) ? lines : [lines];
  arr.forEach((line, i) =>
    node("text", {
      x, y: y + i * size * gap, "text-anchor": anchor, "font-size": size, "font-weight": weight, fill: color,
      "font-family": mono ? "Consolas, monospace" : "Segoe UI, sans-serif",
    }, line),
  );
}

/** Hộp bo góc có tiêu đề và (tùy chọn) dòng phụ. dark=true: nền đậm chữ trắng. */
function box(x, y, w, h, title, sub = [], { fill = "#fff", stroke = C.navy, dark = false, size = 26, subSize = 18, radius = 14 } = {}) {
  node("rect", { x, y, width: w, height: h, rx: radius, fill, stroke, "stroke-width": 2.5 });
  const subs = Array.isArray(sub) ? sub : [sub];
  const total = size + subs.length * subSize * 1.35;
  const top = y + h / 2 - total / 2 + size * 0.8;
  text(x + w / 2, top, title, { size, weight: 700, color: dark ? "#fff" : C.text });
  if (subs.length) text(x + w / 2, top + size * 0.55 + subSize, subs, { size: subSize, color: dark ? "#c9d8ee" : C.gray, gap: 1.35 });
  return { x, y, w, h, cx: x + w / 2, cy: y + h / 2, r: x + w, b: y + h };
}

/** Mũi tên thẳng có nhãn. labelAt: "above" | "below" | "right" | "left". */
function arrow(x1, y1, x2, y2, label = [], { color = "navy", dashed = false, labelAt = "above", size = 19, width = 3 } = {}) {
  node("line", {
    x1, y1, x2, y2, stroke: C[color], "stroke-width": width, "stroke-dasharray": dashed ? "9 7" : undefined,
    "marker-end": `url(#m-${color})`,
  });
  const lines = Array.isArray(label) ? label : [label];
  if (!lines.length || !lines[0]) return;
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  const n = lines.length;
  if (labelAt === "above") text(mx, my - 14 - (n - 1) * size * 1.3, lines, { size, color: C[color], weight: 600 });
  else if (labelAt === "below") text(mx, my + 14 + size, lines, { size, color: C[color], weight: 600 });
  else if (labelAt === "right") text(mx + 14, my - ((n - 1) * size * 1.3) / 2 + size * 0.35, lines, { size, color: C[color], weight: 600, anchor: "start" });
  else text(mx - 14, my - ((n - 1) * size * 1.3) / 2 + size * 0.35, lines, { size, color: C[color], weight: 600, anchor: "end" });
}

/** Tiêu đề hình. */
function title(main, sub) {
  const W = Number(svg.getAttribute("width"));
  text(W / 2, 62, main, { size: 38, weight: 700 });
  if (sub) text(W / 2, 102, sub, { size: 21, color: C.gray });
}

/** Huy hiệu tròn đỏ (đánh dấu chỗ hay có lỗ hổng). */
function badge(x, y, label) {
  const w = label.length * 11 + 26;
  node("rect", { x: x - w / 2, y: y - 17, width: w, height: 34, rx: 17, fill: C.red });
  text(x, y + 7, label, { size: 18, weight: 700, color: "#fff" });
}
