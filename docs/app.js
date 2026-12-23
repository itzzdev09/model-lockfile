import { $, $$, el, editor, python, renderDiff, tabs } from "./ui.js";

const samples = await (await fetch("samples.json")).json();
const run = $("#run"), pin = $("#pin"), status = $("#status");
const say = (t) => { status.textContent = t; };
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
let loads = [], runId = 0;

const ed = editor($("#source .editor"), () => {
  clearLock();
  pin.disabled = true;
  say("Edited. Check again to update the results.");
});
tabs($("#source [role=tablist]"));

function why(l) {
  if (l.pinned) return "Pinned to a commit. The files cannot change.";
  if (!l.model_id) return "The name is built at runtime, so it has to be locked by hand.";
  const risk = l.remote_code ? " It also runs any code the repository ships." : "";
  return (l.revision ? `“${l.revision}” can move to new files at any time.` : "Loads whatever the name points to today.") + risk;
}

function showLoads(r) {
  if (r.error) { loads = []; ed.mark({}); $("#found").replaceChildren(el("li", { className: "empty", textContent: `This is not valid Python: ${r.error}` })); return say("Nothing checked."); }
  loads = r.loads;
  ed.mark(Object.fromEntries(loads.map((l) => [l.line, l.pinned ? "ok" : "bad"])));
  $("#found").replaceChildren(...(loads.length ? loads.map((l) => {
    const b = el("button", { type: "button" },
      el("span", { className: "ln", textContent: l.line, ariaLabel: `Line ${l.line}` }),
      el("span", {}, el("span", { className: "what", textContent: `${l.model_id || "Unknown name"} ` }),
        el("span", { className: `tag ${l.pinned ? "ok" : "bad"}`, textContent: l.pinned ? "Pinned" : "Not pinned" })),
      el("span", { className: "why", textContent: why(l) }));
    b.addEventListener("click", () => ed.go(l.line));
    return el("li", {}, b);
  }) : [el("li", { className: "empty", textContent: "No Hugging Face downloads found in this code." })]));
  const open = loads.filter((l) => !l.pinned).length;
  pin.disabled = !loads.some((l) => l.model_id);
  say(`${plural(loads.length, "download")}, ${open} not pinned`);
}

function clearLock() {
  renderDiff($("#pinned pre"), "", "Pin the versions to see the edited source.");
  $("#lock pre").textContent = $("#bom pre").textContent = "";
  $("#lock pre").append(el("span", { className: "empty", textContent: "Pin the versions to create models.lock." }));
  $("#bom pre").append(el("span", { className: "empty", textContent: "Pin the versions to create the bill of materials." }));
}
function showLock(r) {
  renderDiff($("#pinned pre"), r.diff, "Every download was already pinned.");
  $("#lock pre").textContent = r.lock;
  $("#bom pre").textContent = r.bom;
}

async function guard(work, busy) {
  const id = ++runId;
  run.disabled = pin.disabled = true;
  say(busy);
  try { await work(() => id === runId); } catch (e) { if (id === runId) say(`Could not finish: ${e.message}`); }
  run.disabled = false;
  pin.disabled = !loads.some((l) => l.model_id);
}

// The Hub answers these requests from any page; only the names are sent.
const API = "https://huggingface.co/api/";
async function get(path) {
  const r = await fetch(API + path);
  if (r.ok) return r.json();
  if (r.status === 401 || r.status === 404) return null;
  throw new Error(`Hugging Face answered ${r.status}`);
}
async function ask({ kind, model_id, revision, pinned }) {
  const base = `${kind}s/${model_id}`;
  const info = await get(`${base}${pinned ? `/revision/${revision}` : ""}?blobs=true`);
  if (!info) return null;
  const who = info.author && encodeURIComponent(info.author);
  return { info, account: who ? (await get(`organizations/${who}/overview`)) || (await get(`users/${who}/overview`)) : null };
}

run.addEventListener("click", () => guard(async (live) => {
  const r = await python("check", [ed.area.value]);
  if (live()) { clearLock(); showLoads(r); }
}, "Checking. The first run fetches Python, about 10 MB."));

pin.addEventListener("click", () => guard(async (live) => {
  const code = ed.area.value, todo = new Map();
  for (const l of loads) if (l.model_id && !todo.has(`${l.kind} ${l.model_id}`)) todo.set(`${l.kind} ${l.model_id}`, l);
  const replies = Object.fromEntries(await Promise.all([...todo].map(async ([k, l]) => [k, await ask(l)])));
  const r = await python("lock", [code, JSON.stringify(replies)]);
  if (!live()) return;
  showLock(r);
  $("#t2").click();
  const gone = Object.entries(replies).filter(([, v]) => !v).map(([k]) => k.split(" ")[1]);
  say(`${plural(r.pinned, "download")} pinned to the latest commit` + (gone.length ? `. Not found on Hugging Face: ${gone.join(", ")}` : ""));
}, "Looking up each name on Hugging Face"));

ed.area.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run.click(); } });
ed.set(samples.code);
showLoads(samples.check);
showLock(samples.lock);

// -- model file ----------------------------------------------------------
const drop = $(".drop"), file = $("#file"), scanOut = $("#scanned"), scanSay = $("#scan-status");
const LEVEL = { high: "Dangerous", medium: "Review" };
let scanId = 0;
function showScan(name, findings) {
  const high = findings.filter((f) => f.severity === "high").length;
  scanSay.textContent = high ? `${name}: do not load this file` : findings.length ? `${name}: ${plural(findings.length, "thing")} to review` : `${name}: nothing suspicious found`;
  scanOut.replaceChildren(...(findings.length ? findings.map((f) => el("li", {}, el("div", { className: "empty" },
    el("span", { className: `tag ${f.severity}`, textContent: `${LEVEL[f.severity]} ` }),
    el("code", { textContent: f.target }), el("br"),
    `${f.detail[0].toUpperCase()}${f.detail.slice(1)}${f.member ? `, in ${f.member}` : ""}.`)))
    : [el("li", { className: "empty", textContent: "It only imports what a normal checkpoint needs. That is a good sign, not a guarantee." })]));
}
async function scanFile(f) {
  const id = ++scanId;
  scanOut.replaceChildren();
  scanSay.textContent = `Reading ${f.name}. The first run fetches Python, about 10 MB.`;
  try {
    const r = await python("scan_file", [], f);
    if (id === scanId) showScan(f.name, r.findings);
  } catch (e) { if (id === scanId) scanSay.textContent = `Could not read ${f.name}: ${e.message}`; }
}
for (const b of $$("[data-scan]")) b.addEventListener("click", () => {
  scanId++;
  const s = samples.scans[b.dataset.scan];
  showScan(s.name, s.findings);
});
$("#choose").addEventListener("click", () => file.click());
file.addEventListener("change", () => { if (file.files[0]) scanFile(file.files[0]); file.value = ""; });
for (const t of ["dragenter", "dragover"]) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); });
for (const t of ["dragleave", "drop"]) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); });
drop.addEventListener("drop", (e) => { if (e.dataTransfer.files[0]) scanFile(e.dataTransfer.files[0]); });
showScan(samples.scans.malicious.name, samples.scans.malicious.findings);
