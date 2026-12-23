// Shared by both parts of the page: the editor, copy buttons and the worker.
export const $ = (s, el = document) => el.querySelector(s);
export const $$ = (s, el = document) => [...el.querySelectorAll(s)];
export function el(tag, props = {}, ...kids) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
}

export function editor(root, onEdit) {
  const [nums, paint, area] = [$(".nums", root), $(".paint", root), $("textarea", root)];
  let marks = {}, now = 0;
  const draw = () => {
    const lines = area.value.split("\n");
    nums.replaceChildren(...lines.map((_, i) => el("span", {
      textContent: i + 1, className: (marks[i + 1] ? "hit " : "") + (now === i + 1 ? "now" : "") })));
    paint.replaceChildren(...lines.map((l, i) => el("span", {
      textContent: l, className: (marks[i + 1] || "") + (now === i + 1 ? " now" : "") })));
    sync();
  };
  const sync = () => {
    nums.scrollTop = paint.scrollTop = area.scrollTop;
    paint.scrollLeft = area.scrollLeft;
  };
  area.addEventListener("scroll", sync, { passive: true });
  area.addEventListener("input", () => { marks = {}; now = 0; draw(); onEdit(); });
  return {
    area,
    set(text) { area.value = text; marks = {}; now = 0; area.scrollTop = area.scrollLeft = 0; draw(); },
    mark(m) { marks = m; now = 0; draw(); },
    go(line) {
      now = line;
      const start = area.value.split("\n").slice(0, line - 1).join("\n").length + (line > 1);
      area.focus({ preventScroll: true });
      area.setSelectionRange(start, start);
      const h = parseFloat(getComputedStyle(area).lineHeight);
      area.scrollTop = Math.max(0, (line - 4) * h);
      draw();
      root.scrollIntoView({ block: "nearest" });
    },
  };
}

export function renderDiff(pre, diff, none) {
  if (!diff) return pre.replaceChildren(el("span", { className: "empty", textContent: none }));
  pre.replaceChildren(...diff.replace(/\n$/, "").split("\n").map((l) => el("span", {
    textContent: l,
    className: /^(\+\+\+|---|@@)/.test(l) ? "at" : l[0] === "+" ? "add" : l[0] === "-" ? "del" : "" })));
}

export function tabs(list, onChange) {
  const btns = $$("[role=tab]", list);
  const pick = (b, focus) => {
    for (const t of btns) {
      const on = t === b;
      t.setAttribute("aria-selected", on);
      t.tabIndex = on ? 0 : -1;
      $("#" + t.getAttribute("aria-controls")).hidden = !on;
    }
    if (focus) b.focus();
    onChange?.(b);
  };
  list.addEventListener("click", (e) => { const b = e.target.closest("[role=tab]"); if (b) pick(b); });
  list.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    pick(btns[(btns.indexOf(document.activeElement) + step + btns.length) % btns.length], true);
  });
}

let worker, seq = 0;
const waiting = new Map();
/** Call a function of bridge.py. Python (about 10 MB) is fetched on first use. */
export function python(fn, args, file) {
  if (!worker) {
    worker = new Worker("worker.js", { type: "module" });
    worker.onmessage = ({ data }) => {
      if (data.ready === false) {
        for (const w of waiting.values()) w.reject(new Error(data.error));
        waiting.clear();
        worker.terminate();
        worker = null;
      }
      const w = waiting.get(data.id);
      if (!w) return;
      waiting.delete(data.id);
      data.error ? w.reject(new Error(data.error)) : w.resolve(data.result);
    };
  }
  return new Promise((resolve, reject) => {
    waiting.set(++seq, { resolve, reject });
    worker.postMessage({ id: seq, fn, args, file });
  });
}

for (const box of $$(".cmd")) {
  const b = el("button", { type: "button", className: "btn", textContent: "Copy" });
  b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("pre", box).innerText.trim()); b.textContent = "Copied"; }
    catch { getSelection().selectAllChildren($("pre", box)); b.textContent = "Selected"; }
    setTimeout(() => (b.textContent = "Copy"), 1600);
  });
  box.append(b);
}
