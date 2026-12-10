

/* ==========================================================================
   InvoiceVision — self-contained application engine
   Runs 100% in the browser: IndexedDB-free (localStorage), SHA-256 auth,
   Tesseract.js OCR, rule + statistical extraction, GST validation,
   fuzzy duplicate detection, Isolation Forest anomalies, SQL-free analytics.
   ========================================================================== */
"use strict";

const DB_KEY = "invoicevision.db.v2";
const SESSION_KEY = "invoicevision.session.v2";
const APP = { db: null, user: null, route: "dashboard", queue: [], page: 1, sort: { key: "invoiceDate", dir: "desc" }, filters: {} };

/* ------------------------------ utilities ------------------------------ */
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
const todayISO = () => new Date().toISOString().slice(0, 10);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = (v) => { if (v === null || v === undefined || v === "") return null; const n = Number(String(v).replace(/[^0-9.\-]/g, "")); return isFinite(n) ? n : null; };
const r2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const money = (v, cur) => v === null || v === undefined ? "—" : new Intl.NumberFormat("en-IN", { style: "currency", currency: cur || "INR", maximumFractionDigits: 2 }).format(v);
const numFmt = (v) => v === null || v === undefined ? "—" : new Intl.NumberFormat("en-IN", { maximumFractionDigits: 2 }).format(v);
const fmtDate = (iso) => { if (!iso) return "—"; const d = new Date(iso + "T00:00:00"); return isNaN(d) ? iso : d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" }); };
const monthKey = (iso) => (iso || "").slice(0, 7);
const monthLabel = (k) => { if (!k) return "—"; const [y, m] = k.split("-"); return new Date(Number(y), Number(m) - 1, 1).toLocaleDateString("en-GB", { month: "short", year: "2-digit" }); };
const daysBetween = (a, b) => Math.round((new Date(b + "T00:00:00") - new Date(a + "T00:00:00")) / 86400000);
const sum = (arr, f) => arr.reduce((t, x) => t + (Number(f ? f(x) : x) || 0), 0);
const clamp = (n, a, b) => Math.max(a, Math.min(b, n));
const byId = (id) => document.getElementById(id);

async function sha256Hex(buf) {
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashPassword(pw, salt) { return sha256Hex(new TextEncoder().encode(salt + "::" + pw)); }

function toast(title, msg, kind) {
  const el = document.createElement("div");
  el.className = "toast " + (kind || "");
  el.innerHTML = "<b>" + esc(title) + "</b>" + esc(msg || "");
  byId("toasts").appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; el.style.transform = "translateY(6px)"; }, 3600);
  setTimeout(() => el.remove(), 4000);
}

/* ------------------------------ persistence ---------------------------- */
function loadDb() {
  try { APP.db = JSON.parse(localStorage.getItem(DB_KEY)) || null; } catch { APP.db = null; }
  if (!APP.db) APP.db = { users: [], invoices: [], meta: { created: new Date().toISOString() } };
  if (!Array.isArray(APP.db.users)) APP.db.users = [];
  if (!Array.isArray(APP.db.invoices)) APP.db.invoices = [];
}
function saveDb() {
  try { localStorage.setItem(DB_KEY, JSON.stringify(APP.db)); return true; }
  catch (e) {
    toast("Storage full", "Delete some invoices or clear the browser storage for this site.", "err");
    return false;
  }
}
function saveSession(userId) { localStorage.setItem(SESSION_KEY, userId); }
function clearSession() { localStorage.removeItem(SESSION_KEY); }
function restoreSession() {
  const id = localStorage.getItem(SESSION_KEY);
  APP.user = APP.db.users.find((u) => u.id === id) || null;
  return APP.user;
}
const myInvoices = () => APP.db.invoices.filter((i) => i.userId === APP.user.id);

/* ------------------------------ auth ----------------------------------- */
async function register(name, email, password) {
  email = String(email || "").trim().toLowerCase();
  if (!name || name.trim().length < 2) return { ok: false, error: "Enter your full name." };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return { ok: false, error: "Enter a valid email address." };
  if (String(password).length < 8) return { ok: false, error: "Password must be at least 8 characters." };
  if (APP.db.users.some((u) => u.email === email)) return { ok: false, error: "An account with this email already exists." };
  const salt = uid();
  const user = { id: uid(), name: name.trim(), email, salt, pwHash: await hashPassword(password, salt), createdAt: new Date().toISOString(), settings: { geminiKey: "", geminiModel: "gemini-2.0-flash" } };
  APP.db.users.push(user); saveDb(); saveSession(user.id); APP.user = user;
  return { ok: true };
}
async function login(email, password) {
  email = String(email || "").trim().toLowerCase();
  const user = APP.db.users.find((u) => u.email === email);
  if (!user) return { ok: false, error: "No account found for that email." };
  const h = await hashPassword(password, user.salt);
  if (h !== user.pwHash) return { ok: false, error: "Incorrect password." };
  APP.user = user; saveSession(user.id);
  return { ok: true };
}
async function changePassword(current, next) {
  const u = APP.user;
  if ((await hashPassword(current, u.salt)) !== u.pwHash) return { ok: false, error: "Current password is incorrect." };
  if (String(next).length < 8) return { ok: false, error: "New password must be at least 8 characters." };
  u.pwHash = await hashPassword(next, u.salt); saveDb();
  return { ok: true };
}

/* ------------------------------ date parsing --------------------------- */
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, sept: 9, oct: 10, nov: 11, dec: 12 };
const pad = (n) => String(n).padStart(2, "0");
const validYmd = (y, m, d) => {
  if (!y || !m || !d) return null;
  y = Number(y); m = Number(m); d = Number(d);
  if (y < 1900 || y > 2200 || m < 1 || m > 12 || d < 1 || d > 31) return null;
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  return y + "-" + pad(m) + "-" + pad(d);
};
/* Indian invoices default to dd/mm/yyyy. If the first group cannot be a month
   (>12) the order is unambiguous; otherwise dd/mm wins, mm/dd only when the
   second group is also impossible as a day. */
function parseDate(raw) {
  if (!raw) return null;
  const s = String(raw).replace(/\s+/g, " ").trim();
  let m = s.match(/(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})/);
  if (m) return validYmd(m[1], m[2], m[3]);
  m = s.match(/\b(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})\b/);
  if (m) {
    let a = Number(m[1]), b = Number(m[2]), y = Number(m[3]);
    if (y < 100) y += 2000;
    if (a > 12 && b <= 12) return validYmd(y, b, a);
    if (b > 12 && a <= 12) return validYmd(y, a, b);
    return validYmd(y, b, a) || validYmd(y, a, b);
  }
  m = s.match(/\b(\d{1,2})\s*[-\s]\s*([A-Za-z]{3,9})\.?\s*[-\s,]\s*(\d{2,4})\b/);
  if (m) { const mo = MONTHS[m[2].toLowerCase().slice(0, 4)] || MONTHS[m[2].toLowerCase().slice(0, 3)]; let y = Number(m[3]); if (y < 100) y += 2000; return validYmd(y, mo, m[1]); }
  m = s.match(/\b([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4})\b/);
  if (m) { const mo = MONTHS[m[1].toLowerCase().slice(0, 3)]; return validYmd(m[3], mo, m[2]); }
  return null;
}

/* ------------------------------ extraction ----------------------------- */
const COMPANY_RE = /\b(pvt|private|ltd|limited|llp|inc|corp|corporation|co\.|company|technologies|technology|solutions|systems|enterprises?|traders?|industries|services|associates|consulting|agency|agencies|store|mart|exports?|infotech|softwares?|llp)\b/i;
const NOISE_RE = /^(invoice|tax invoice|bill|bill of supply|proforma|purchase order|original|duplicate|copy|gstin|gst no|pan|customer|buyer|bill to|ship to|terms|thank you|note|bank|ifsc|account|declaration|subject to|for any|authorised|signature|e\.?&?o\.?e)/i;

function extractFields(text) {
  const raw = String(text || "");
  const lines = raw.split(/\r?\n/).map((l) => l.replace(/\s+/g, " ").trim()).filter(Boolean);
  const out = { vendor_name: null, invoice_number: null, invoice_date: null, due_date: null, subtotal: null, cgst: null, sgst: null, igst: null, total_amount: null, currency: null, gstin: null, items: [], confidence: null, notes: [] };

  /* --- invoice number --- */
  const numPatterns = [
    /(?:invoice|inv|bill)\s*(?:no|num|number|#|id)?\s*[:\-#.]?\s*([A-Za-z0-9][A-Za-z0-9\/\-_]{2,24})/i,
    /\b(INV[-\/]?[0-9]{2,})\b/i,
    /\b([A-Z]{2,5}[-\/][0-9]{3,8})\b/
  ];
  for (const re of numPatterns) {
    const m = raw.match(re);
    if (m && m[1] && /[0-9]/.test(m[1]) && !/^(no|number|date|the|and|for|of|to|is)$/i.test(m[1])) { out.invoice_number = m[1].replace(/[.,;:]$/, "").toUpperCase(); break; }
  }

  /* --- dates --- */
  const dateLine = (re) => lines.find((l) => re.test(l));
  const INV_RE = /invoice\s*date|date\s*of\s*invoice|bill\s*date|dated/i;
  const DUE_RE = /due\s*date|payment\s*due|due\s*on|due\b/i;
  /* Slice each line from its own keyword so two dates on one line stay distinct. */
  const afterKw = (line, re) => { const i = line.search(re); return i >= 0 ? line.slice(i) : line; };
  const invLine = dateLine(INV_RE) || dateLine(/\bdate\b/i);
  if (invLine) out.invoice_date = parseDate(afterKw(invLine, INV_RE));
  const dueLine = dateLine(DUE_RE);
  if (dueLine) out.due_date = parseDate(afterKw(dueLine, DUE_RE));
  if (!out.invoice_date) { for (const l of lines) { const d = parseDate(l); if (d) { out.invoice_date = d; break; } } }

  /* --- amounts: last number on a labelled line --- */
  const lastNum = (line) => { const ms = [...line.matchAll(/(\d[\d,]*(?:\.\d{1,2})?)/g)].map((m) => num(m[1])).filter((n) => n !== null); return ms.length ? ms[ms.length - 1] : null; };
  const findAmount = (res, exclude) => {
    for (const l of lines) {
      if (exclude && exclude.test(l)) continue;
      if (res.test(l)) { const v = lastNum(l); if (v !== null) return v; }
    }
    return null;
  };
  out.subtotal = findAmount(/sub\s*-?\s*total|taxable\s*value|net\s*amount|amount\s*before\s*tax/i, /grand|total\s*amount/i);
  out.cgst = findAmount(/\bcgst\b|central\s*gst/i);
  out.sgst = findAmount(/\bsgst\b|state\s*gst|utgst/i);
  out.igst = findAmount(/\bigst\b|integrated\s*gst/i);
  const grandLine = lines.filter((l) => /grand\s*total|total\s*amount\s*payable|amount\s*payable|net\s*payable|invoice\s*total/i.test(l)).pop();
  out.total_amount = grandLine ? lastNum(grandLine) : findAmount(/^\s*(grand\s*)?total\b|total\b/i, /sub\s*-?\s*total|cgst|sgst|igst|tax/i);
  if (out.total_amount === null) {
    const all = lines.map(lastNum).filter((n) => n !== null);
    if (all.length) out.total_amount = Math.max(...all);
  }
  if (out.cgst === null && out.sgst === null && out.igst === null) {
    const tax = findAmount(/\btax\b|gst\s*@|gst\s*amount/i, /gstin/i);
    if (tax !== null) { out.cgst = r2(tax / 2); out.sgst = r2(tax / 2); out.notes.push("Single tax line split evenly into CGST/SGST — verify the rate."); }
  }

  /* --- GSTIN --- */
  const g = raw.match(/\b(\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z])\b/);
  if (g) out.gstin = g[1];

  /* --- currency --- */
  if (/₹|\brs\.?\b|\binr\b/i.test(raw)) out.currency = "INR";
  else if (/\$|\busd\b/i.test(raw)) out.currency = "USD";
  else if (/€|\beur\b/i.test(raw)) out.currency = "EUR";
  else out.currency = "INR";

  /* --- line items --- */
  const items = [];
  for (const l of lines) {
    const m = l.match(/^(.{3,70}?)\s{1,}(\d{1,4}(?:\.\d+)?)\s+(?:x\s*)?([\d,]+(?:\.\d{1,2})?)\s+([\d,]+(?:\.\d{1,2})?)$/);
    if (m && !/total|subtotal|cgst|sgst|igst|tax|gstin/i.test(m[1])) {
      const q = Number(m[2]), up = num(m[3]), tp = num(m[4]);
      if (q > 0 && up > 0 && tp > 0 && Math.abs(q * up - tp) <= Math.max(2, tp * 0.03)) {
        items.push({ description: m[1].trim().replace(/^\d+[).]\s*/, ""),quantity: q, unit_price: up, total_price: tp });
      }
    }
  }
  out.items = items.slice(0, 40);

  /* --- vendor --- */
  const labelled = lines.find((l) => /^(from|seller|vendor|supplier|billed\s*by|sold\s*by|company)\b/i.test(l));
  if (labelled) {
    const after = labelled.replace(/^(from|seller|vendor|supplier|billed\s*by|sold\s*by|company)\s*[:\-]?\s*/i, "").trim();
    if (after.length >= 3) out.vendor_name = after.slice(0, 80);
  }
  if (!out.vendor_name) {
    const cands = lines.slice(0, 12).filter((l) => l.length >= 3 && l.length <= 70 && !NOISE_RE.test(l) && !/^\d/.test(l) && !/invoice|bill|gstin|date|no\./i.test(l) && COMPANY_RE.test(l));
    if (cands.length) out.vendor_name = cands[0];
  }
  if (!out.vendor_name) {
    const first = lines.slice(0, 6).find((l) => l.length >= 3 && l.length <= 60 && !/^\d/.test(l) && !NOISE_RE.test(l) && !/invoice|gst|date/i.test(l));
    if (first) out.vendor_name = first;
  }
  if (out.vendor_name) out.vendor_name = out.vendor_name.replace(/^(tax\s*)?invoice\s*/i, "").trim();

  /* --- derivation + confidence --- */
  if (out.subtotal === null && out.items.length) out.subtotal = r2(sum(out.items, (i) => i.total_price));
  const gstSum = sum([out.cgst, out.sgst, out.igst]);
  if (out.total_amount === null && out.subtotal !== null) out.total_amount = r2(out.subtotal + gstSum);
  if (out.subtotal === null && out.total_amount !== null && gstSum > 0) out.subtotal = r2(out.total_amount - gstSum);
  if (!out.due_date && out.invoice_date) out.due_date = null;

  const core = ["vendor_name", "invoice_number", "invoice_date", "total_amount"];
  const found = core.filter((k) => out[k] !== null && out[k] !== undefined).length;
  const extra = ["due_date", "subtotal", "cgst", "sgst", "igst"].filter((k) => out[k] !== null && out[k] !== undefined).length;
  out.confidence = Math.round(((found / core.length) * 0.72 + (extra / 5) * 0.28) * 100);
  return out;
}

/* ------------------------------ validation ----------------------------- */
function validateInvoice(inv) {
  const checks = [];
  const add = (status, message) => checks.push({ status, message });
  const cur = inv.currency || "INR";

  if (!inv.vendor_name) add("fail", "Vendor name is missing.");
  else if (inv.vendor_name.length < 3) add("warn", "Vendor name looks incomplete (" + inv.vendor_name + ").");

  if (!inv.invoice_number) add("fail", "Invoice number is missing.");
  else if (!/^[A-Za-z0-9][A-Za-z0-9\/\-_#.]{2,29}$/.test(inv.invoice_number)) add("warn", "Invoice number '" + inv.invoice_number + "' contains unusual characters or is very short.");
  else add("ok", "Invoice number present and well-formed.");

  if (!inv.invoice_date) add("fail", "Invoice date is missing or could not be parsed.");
  else {
    const future = daysBetween(todayISO(), inv.invoice_date);
    if (future > 1) add("fail", "Invoice date " + fmtDate(inv.invoice_date) + " is in the future.");
    else if (daysBetween(inv.invoice_date, todayISO()) > 365 * 3) add("warn", "Invoice date is more than 3 years old.");
    else add("ok", "Invoice date is within a valid range.");
  }

  if (inv.due_date && inv.invoice_date) {
    if (daysBetween(inv.invoice_date, inv.due_date) < 0) add("fail", "Due date is earlier than the invoice date.");
    else if (daysBetween(inv.invoice_date, inv.due_date) === 0) add("warn", "Due date equals the invoice date — verify the credit period.");
    else add("ok", "Due date is after the invoice date (" + daysBetween(inv.invoice_date, inv.due_date) + " day credit).");
  } else if (!inv.due_date) add("warn", "No due date found — payment status defaults to pending.");

  const itemsTotal = inv.items && inv.items.length ? r2(sum(inv.items, (i) => i.total_price || (i.quantity || 0) * (i.unit_price || 0))) : null;
  if (itemsTotal !== null && inv.subtotal !== null) {
    const diff = Math.abs(itemsTotal - inv.subtotal);
    if (diff > Math.max(1, inv.subtotal * 0.01)) add("fail", "Line items total " + money(itemsTotal, cur) + " but subtotal says " + money(inv.subtotal, cur) + " (difference " + money(diff, cur) + ").");
    else add("ok", "Line items reconcile with the subtotal (" + money(itemsTotal, cur) + ").");
  } else if (inv.subtotal === null) add("warn", "Subtotal is missing.");

  const cgst = inv.cgst || 0, sgst = inv.sgst || 0, igst = inv.igst || 0;
  const gst = r2(cgst + sgst + igst);
  if (gst > 0) {
    if (cgst > 0 && sgst > 0 && igst > 0) add("warn", "CGST, SGST and IGST are all populated — an Indian tax invoice normally uses either CGST+SGST (intra-state) or IGST (inter-state), not both.");
    else if (cgst > 0 && sgst > 0 && Math.abs(cgst - sgst) > Math.max(2, cgst * 0.02)) add("fail", "CGST (" + money(cgst, cur) + ") and SGST (" + money(sgst, cur) + ") should be equal for intra-state supply.");
    else if (igst > 0) add("ok", "IGST-only structure detected (inter-state supply).");
    else add("ok", "CGST + SGST structure detected (intra-state supply).");

    if (inv.subtotal) {
      const rate = (gst / inv.subtotal) * 100;
      if (rate > 30) add("warn", "Effective GST rate is " + rate.toFixed(1) + "% — above the typical 28% ceiling.");
      else add("ok", "Effective GST rate " + rate.toFixed(1) + "% is within the normal 0–28% band.");
    }
  } else add("warn", "No GST components found — confirm this is not a taxable Indian invoice.");

  if (inv.subtotal !== null && inv.total_amount !== null) {
    const expected = r2(inv.subtotal + gst);
    const diff = Math.abs(expected - inv.total_amount);
    if (diff > Math.max(1, expected * 0.01)) add("fail", "Total " + money(inv.total_amount, cur) + " does not equal subtotal + GST (" + money(expected, cur) + "). Off by " + money(diff, cur) + ".");
    else add("ok", "Total reconciles: subtotal + GST = " + money(expected, cur) + ".");
  } else if (inv.total_amount === null) add("fail", "Total amount is missing.");

  if (inv.duplicate_of && inv.duplicate_of.length) add("warn", "Possible duplicate of " + inv.duplicate_of.length + " existing invoice(s).");

  const fails = checks.filter((c) => c.status === "fail").length;
  const warns = checks.filter((c) => c.status === "warn").length;
  const status = fails ? "invalid" : warns ? "review" : "valid";
  return { status, checks, fails, warns };
}

/* ------------------------------ duplicates ----------------------------- */
function bigrams(s) {
  s = String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const set = new Set();
  for (let i = 0; i < s.length - 1; i++) set.add(s.slice(i, i + 2));
  return set;
}
function dice(a, b) {
  const A = bigrams(a), B = bigrams(b);
  if (!A.size || !B.size) return 0;
  let inter = 0;
  A.forEach((x) => { if (B.has(x)) inter++; });
  return (2 * inter) / (A.size + B.size);
}
function findDuplicates(inv, others) {
  const hits = [];
  for (const o of others) {
    if (o.id === inv.id) continue;
    let score = 0;
    const reasons = [];
    if (inv.file_hash && o.file_hash && inv.file_hash === o.file_hash) { score = 1; reasons.push("identical file (SHA-256 match)"); }
    else {
      const vendorSim = dice(inv.vendor_name, o.vendor_name);
      const numberSim = dice(inv.invoice_number, o.invoice_number);
      const sameNumber = inv.invoice_number && o.invoice_number && String(inv.invoice_number).toUpperCase() === String(o.invoice_number).toUpperCase();
      const sameDate = inv.invoice_date && o.invoice_date && inv.invoice_date === o.invoice_date;
      const amountClose = inv.total_amount && o.total_amount && Math.abs(inv.total_amount - o.total_amount) <= Math.max(1, inv.total_amount * 0.02);
      score = numberSim * 0.45 + vendorSim * 0.25 + (sameDate ? 0.15 : 0) + (amountClose ? 0.15 : 0);
      if (sameNumber) reasons.push("same invoice number (" + o.invoice_number + ")");
      if (sameDate) reasons.push("same invoice date");
      if (amountClose) reasons.push("same total amount");
      if (vendorSim > 0.7) reasons.push("similar vendor name");
      if (sameNumber && sameDate && amountClose) score = 1;
    }
    if (score >= 0.72) hits.push({ id: o.id, vendor: o.vendor_name, number: o.invoice_number, date: o.invoice_date, total: o.total_amount, score: Math.round(score * 100), reasons });
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, 5);
}

/* ------------------------------ Isolation Forest ----------------------- */
function buildIsolationForest(data, nTrees, sampleSize) {
  const n = data.length, psi = Math.min(sampleSize || 64, n), dims = data[0].length;
  const c = (m) => { if (m <= 1) return 0; if (m === 2) return 1; return 2 * (Math.log(m - 1) + 0.5772156649) - (2 * (m - 1) / m); };
  function build(rows, depth, maxDepth) {
    if (depth >= maxDepth || rows.length <= 1) return { size: rows.length, leaf: true };
    const dim = Math.floor(Math.random() * dims);
    const vals = rows.map((r) => r[dim]);
    const min = Math.min(...vals), max = Math.max(...vals);
    if (min === max) return { size: rows.length, leaf: true };
    const split = min + Math.random() * (max - min);
    return { dim, split, leaf: false, left: build(rows.filter((r) => r[dim] < split), depth + 1, maxDepth), right: build(rows.filter((r) => r[dim] >= split), depth + 1, maxDepth) };
  }
  function path(node, row, depth) {
    if (node.leaf) return depth + c(node.size);
    return path(row[node.dim] < node.split ? node.left : node.right, row, depth + 1);
  }
  const maxDepth = Math.ceil(Math.log2(Math.max(2, psi)));
  const trees = [];
  for (let t = 0; t < nTrees; t++) {
    const sample = [];
    for (let i = 0; i < psi; i++) sample.push(data[Math.floor(Math.random() * n)]);
    trees.push(build(sample, 0, maxDepth));
  }
  return {
    score(row) {
      const h = trees.reduce((acc, tr) => acc + path(tr, row, 0), 0) / trees.length;
      return Math.pow(2, -h / (c(psi) || 1));
    }
  };
}

function scoreAnomalies(invoices) {
  const result = {};
  const usable = invoices.filter((i) => i.total_amount && i.total_amount > 0);
  const amounts = usable.map((i) => i.total_amount);
  const mean = amounts.length ? sum(amounts) / amounts.length : 0;
  const sd = amounts.length > 1 ? Math.sqrt(sum(amounts.map((a) => Math.pow(a - mean, 2))) / amounts.length) : 0;
  const sorted = [...amounts].sort((a, b) => a - b);
  const median = sorted.length ? sorted[Math.floor(sorted.length / 2)] : 0;
  const byVendor = {};
  usable.forEach((i) => { const k = (i.vendor_name || "unknown").toLowerCase(); (byVendor[k] = byVendor[k] || []).push(i.total_amount); });

  let forest = null;
  if (usable.length >= 8) {
    const rows = usable.map((i) => [Math.log(Math.max(1, i.total_amount)), i.invoice_date && i.due_date ? clamp(daysBetween(i.invoice_date, i.due_date), -30, 180) : 30]);
    forest = buildIsolationForest(rows, 60, 48);
    usable.forEach((inv, idx) => {
      const s = forest.score(rows[idx]);
      result[inv.id] = { score: s, model: "isolation_forest", reasons: [] };
      if (s > 0.63) result[inv.id].reasons.push("Isolation Forest flagged this record (score " + s.toFixed(2) + ") against " + usable.length + " historical invoices.");
    });
  }

  invoices.forEach((inv) => {
    const entry = result[inv.id] || (result[inv.id] = { score: 0, model: "rules", reasons: [] });
    const a = inv.total_amount;
    if (a && amounts.length >= 3) {
      if (sd > 0 && a > mean + 2.5 * sd) { entry.reasons.push("Amount " + money(a, inv.currency) + " is " + ((a - mean) / sd).toFixed(1) + "σ above the average of " + money(mean, inv.currency) + "."); entry.score = Math.max(entry.score, 0.7); }
      else if (median > 0 && a > median * 4) { entry.reasons.push("Amount " + money(a, inv.currency) + " is over 4× the median invoice value (" + money(median, inv.currency) + ")."); entry.score = Math.max(entry.score, 0.64); }
    }
    const vk = (inv.vendor_name || "").toLowerCase();
    const vList = byVendor[vk] || [];
    if (a && vList.length >= 3) {
      const vAvg = sum(vList) / vList.length;
      if (a > vAvg * 2.8 && vList.some((x) => x !== a)) { entry.reasons.push("Unusual value for this vendor: " + money(a, inv.currency) + " vs vendor average " + money(vAvg, inv.currency) + "."); entry.score = Math.max(entry.score, 0.6); }
    }
    if (inv.invoice_date && inv.due_date && daysBetween(inv.invoice_date, inv.due_date) < 0) { entry.reasons.push("Due date precedes the invoice date."); entry.score = Math.max(entry.score, 0.75); }
    if (inv.subtotal != null && inv.total_amount != null) {
      const expected = r2(inv.subtotal + (inv.cgst || 0) + (inv.sgst || 0) + (inv.igst || 0));
      if (Math.abs(expected - inv.total_amount) > Math.max(1, expected * 0.02)) { entry.reasons.push("Total does not reconcile with subtotal + tax (off by " + money(Math.abs(expected - inv.total_amount), inv.currency) + ")."); entry.score = Math.max(entry.score, 0.68); }
    }
    if (inv.duplicate_of && inv.duplicate_of.length) { entry.reasons.push("Possible duplicate of " + inv.duplicate_of.length + " existing invoice(s)."); entry.score = Math.max(entry.score, 0.66); }
    const dow = inv.invoice_date ? new Date(inv.invoice_date + "T00:00:00").getDay() : null;
    if (dow === 0 && a > mean) { entry.reasons.push("Issued on a Sunday — unusual for a vendor payment run."); entry.score = Math.max(entry.score, 0.55); }
    entry.flagged = entry.reasons.length > 0 && entry.score >= 0.55;
    entry.score = Math.round(entry.score * 100) / 100;
  });
  return result;
}

/* ------------------------------ analytics ------------------------------ */
function computeStats(invoices) {
  const active = invoices.filter((i) => !i.deleted);
  const withStatus = active.map((i) => ({ ...i, pstat: paymentStatusOf(i) }));
  const total = sum(withStatus, (i) => i.total_amount || 0);
  const paid = sum(withStatus.filter((i) => i.pstat === "paid"), (i) => i.total_amount || 0);
  const pending = sum(withStatus.filter((i) => i.pstat === "pending"), (i) => i.total_amount || 0);
  const overdue = withStatus.filter((i) => i.pstat === "overdue");
  const flagged = withStatus.filter((i) => i.anomaly_status === "flagged" || (i.duplicate_of && i.duplicate_of.length));
  const months = {};
  withStatus.forEach((i) => {
    if (!i.invoice_date) return;
    const k = monthKey(i.invoice_date);
    months[k] = months[k] || { month: monthLabel(k), key: k, total: 0, count: 0, gst: 0 };
    months[k].total = r2(months[k].total + (i.total_amount || 0));
    months[k].count++;
    months[k].gst = r2(months[k].gst + (i.cgst || 0) + (i.sgst || 0) + (i.igst || 0));
  });
  const monthly = Object.keys(months).sort().map((k) => months[k]);
  const vendors = {};
  withStatus.forEach((i) => {
    const k = i.vendor_name || "Unknown";
    vendors[k] = vendors[k] || { vendor: k, total: 0, count: 0 };
    vendors[k].total = r2(vendors[k].total + (i.total_amount || 0));
    vendors[k].count++;
  });
  const vendorList = Object.values(vendors).sort((a, b) => b.total - a.total);
  return {
    total_invoices: active.length,
    total_amount: r2(total),
    paid_amount: r2(paid),
    pending_amount: r2(pending),
    overdue_count: overdue.length,
    overdue_amount: r2(sum(overdue, (i) => i.total_amount || 0)),
    flagged_count: flagged.length,
    gst_total: r2(sum(withStatus, (i) => (i.cgst || 0) + (i.sgst || 0) + (i.igst || 0))),
    avg_amount: active.length ? r2(total / active.length) : 0,
    monthly,
    vendors: vendorList,
    status_split: [
      { name: "Paid", value: withStatus.filter((i) => i.pstat === "paid").length },
      { name: "Pending", value: withStatus.filter((i) => i.pstat === "pending").length },
      { name: "Overdue", value: overdue.length }
    ],
    byId: withStatus
  };
}
function paymentStatusOf(inv) {
  if (inv.payment_status === "paid") return "paid";
  if (inv.due_date && inv.due_date < todayISO()) return "overdue";
  if (!inv.due_date && inv.invoice_date && daysBetween(inv.invoice_date, todayISO()) > 30) return "overdue";
  return "pending";
}

/* ------------------------------ charts (SVG) --------------------------- */
function barChart(data, opts) {
  opts = opts || {};
  const w = 520, h = opts.height || 210, pad = { t: 12, r: 8, b: 34, l: 46 };
  if (!data.length) return '<div class="empty">No data yet</div>';
  const max = Math.max(...data.map((d) => d.value)) || 1;
  const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
  const bw = iw / data.length;
  const bars = data.map((d, i) => {
    const bh = Math.max(2, (d.value / max) * ih);
    const x = pad.l + i * bw + bw * 0.16, y = pad.t + ih - bh, bwi = bw * 0.68;
    return '<rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + bwi.toFixed(1) + '" height="' + bh.toFixed(1) + '" rx="4" fill="' + (opts.color || "#2563eb") + '" opacity="' + (d.dim ? 0.45 : 0.92) + '"><title>' + esc(d.label) + ": " + money(d.value) + "</title></rect>" +
      '<text x="' + (x + bwi / 2).toFixed(1) + '" y="' + (h - 12) + '" text-anchor="middle" font-size="10" fill="#94a3b8">' + esc(d.label) + "</text>" +
      (d.value ? '<text x="' + (x + bwi / 2).toFixed(1) + '" y="' + (y - 4).toFixed(1) + '" text-anchor="middle" font-size="9.5" fill="#64748b">' + shortNum(d.value) + "</text>" : "");
  }).join("");
  const grid = [0, 0.5, 1].map((f) => '<line x1="' + pad.l + '" x2="' + (w - pad.r) + '" y1="' + (pad.t + ih * f) + '" y2="' + (pad.t + ih * f) + '" stroke="#eef1f5"/>').join("");
  return '<svg class="chart" viewBox="0 0 ' + w + " " + h + '" preserveAspectRatio="xMidYMid meet">' + grid + bars + "</svg>";
}
function lineChart(data, opts) {
  opts = opts || {};
  const w = 520, h = opts.height || 210, pad = { t: 12, r: 10, b: 34, l: 44 };
  if (data.length < 2) return '<div class="empty">Need at least two months of data</div>';
  const max = Math.max(...data.map((d) => d.value)) || 1;
  const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
  const px = (i) => pad.l + (i / (data.length - 1)) * iw;
  const py = (v) => pad.t + ih - (v / max) * ih;
  const pts = data.map((d, i) => px(i) + "," + py(d.value).toFixed(1)).join(" ");
  const area = pad.l + "," + (pad.t + ih) + " " + pts + " " + px(data.length - 1) + "," + (pad.t + ih);
  const dots = data.map((d, i) => '<circle cx="' + px(i).toFixed(1) + '" cy="' + py(d.value).toFixed(1) + '" r="3.2" fill="#2563eb"><title>' + esc(d.label) + ": " + numFmt(d.value) + "</title></circle>").join("");
  const labels = data.map((d, i) => '<text x="' + px(i).toFixed(1) + '" y="' + (h - 12) + '" text-anchor="middle" font-size="10" fill="#94a3b8">' + esc(d.label) + "</text>").join("");
  return '<svg class="chart" viewBox="0 0 ' + w + " " + h + '" preserveAspectRatio="xMidYMid meet">' +
    '<polygon points="' + area + '" fill="' + (opts.color || "#2563eb") + '" opacity="0.09"/>' +
    '<polyline points="' + pts + '" fill="none" stroke="' + (opts.color || "#2563eb") + '" stroke-width="2.2" stroke-linejoin="round"/>' +
    dots + labels + "</svg>";
}
function donutChart(data, opts) {
  opts = opts || {};
  const colors = ["#2563eb", "#60a5fa", "#f59e0b", "#a78bfa"];
  const total = sum(data, (d) => d.value);
  const size = 200, cx = 100, cy = 100, R = 74, r = 50;
  if (!total) return '<div class="empty">No data yet</div>';
  let angle = -Math.PI / 2;
  const arcs = data.map((d, i) => {
    const frac = d.value / total, a2 = angle + frac * Math.PI * 2;
    const large = frac > 0.5 ? 1 : 0;
    const p = (rad, ang) => (cx + rad * Math.cos(ang)).toFixed(2) + "," + (cy + rad * Math.sin(ang)).toFixed(2);
    const path = "M" + p(R, angle) + " A" + R + "," + R + " 0 " + large + " 1 " + p(R, a2) + " L" + p(r, a2) + " A" + r + "," + r + " 0 " + large + " 0 " + p(r, angle) + "Z";
    const seg = d.value ? '<path d="' + path + '" fill="' + colors[i % colors.length] + '"><title>' + esc(d.name) + ": " + d.value + "</title></path>" : "";
    angle = a2; return seg;
  }).join("");
  const legend = data.map((d, i) => '<span><i style="background:' + colors[i % colors.length] + '"></i>' + esc(d.name) + " · " + d.value + "</span>").join("");
  return '<svg class="chart" viewBox="0 0 ' + size + " " + size + '" style="max-height:180px">' + arcs +
    '<text x="100" y="96" text-anchor="middle" font-size="20" font-weight="700" fill="#0f172a">' + total + "</text>" +
    '<text x="100" y="114" text-anchor="middle" font-size="10" fill="#94a3b8">invoices</text></svg>' +
    '<div class="legend" style="justify-content:center">' + legend + "</div>";
}
function hBarChart(data, opts) {
  if (!data.length) return '<div class="empty">No data yet</div>';
  const max = Math.max(...data.map((d) => d.value)) || 1;
  return data.map((d) => '<div style="margin-bottom:9px"><div class="spread" style="font-size:12px;margin-bottom:3px"><span class="trunc" style="max-width:65%">' + esc(d.label) + '</span><span style="font-weight:650">' + shortNum(d.value) + "</span></div>" +
    '<div class="progress" style="height:7px"><i style="width:' + ((d.value / max) * 100).toFixed(1) + "%;background:" + (opts && opts.color || "#60a5fa") + '"></i></div></div>').join("");
}
function shortNum(v) {
  const n = Number(v) || 0;
  if (Math.abs(n) >= 10000000) return "₹" + (n / 10000000).toFixed(1) + "Cr";
  if (Math.abs(n) >= 100000) return "₹" + (n / 100000).toFixed(1) + "L";
  if (Math.abs(n) >= 1000) return "₹" + (n / 1000).toFixed(1) + "k";
  return "₹" + Math.round(n);
}

/* @@VIEWS@@ */
/* ============================== icons ============================== */
const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  upload: '<path d="M12 16V4m0 0L7 9m5-5 5 5M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>',
  invoices: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v6h5"/><path d="M9.5 15h5M9.5 18h3"/>',
  validation: '<path d="m9 12 2 2 4-4"/><path d="M12 3l7 4v5c0 4-3 7.5-7 9-4-1.5-7-5-7-9V7l7-4Z"/>',
  anomaly: '<path d="M12 9v4m0 4h.01"/><path d="M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
  assistant: '<path d="M21 12a8 8 0 0 1-8 8H8l-4 3v-5.5A8 8 0 0 1 12 4a8 8 0 0 1 9 8Z"/>',
  reports: '<path d="M4 20h16M7 16V9m5 7V5m5 11v-4"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 3v2m0 14v2M3 12h2m14 0h2M6 6l1.5 1.5M16.5 16.5 18 18M18 6l-1.5 1.5M7.5 16.5 6 18"/>',
  logout: '<path d="M15 12H3m0 0 4-4m-4 4 4 4m5-11h5a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-5"/>',
  check: '<path d="m5 13 4 4L19 7"/>',
  trash: '<path d="M4 7h16M9 7V5h6v2M6 7l1 13h10l1-13"/>',
  edit: '<path d="M4 20h4l10-10-4-4L4 16v4Z"/><path d="m13.5 6.5 4 4"/>',
  eye: '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="3"/>',
  spark: '<path d="M12 3v4m0 10v4M3 12h4m10 0h4M6.3 6.3l2.8 2.8m5.8 5.8 2.8 2.8m0-11.4-2.8 2.8m-5.8 5.8-2.8 2.8"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  down: '<path d="M12 4v12m0 0-5-5m5 5 5-5M4 20h16"/>',
  print: '<path d="M7 8V3h10v5M6 18H5a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2h-1"/><rect x="7" y="14" width="10" height="7" rx="1"/>',
  file: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v6h5"/>'
};
const svg = (n, cls) => '<svg viewBox="0 0 24 24" class="' + (cls || "") + '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + (ICONS[n] || ICONS.file) + "</svg>";

const NAV = [
  ["dashboard", "Dashboard", "dashboard"],
  ["upload", "Upload Invoice", "upload"],
  ["invoices", "All Invoices", "invoices"],
  ["validation", "Validation", "validation"],
  ["anomalies", "Anomaly Detection", "anomaly"],
  ["assistant", "AI Assistant", "assistant"],
  ["reports", "Reports", "reports"],
  ["settings", "Settings", "settings"]
];
const META = {
  dashboard: ["Dashboard", "Live metrics computed from your stored invoices"],
  upload: ["Upload Invoice", "Images, PDFs, pasted text or manual entry"],
  invoices: ["All Invoices", "Search, sort, filter and manage every record"],
  validation: ["Validation", "Rule-based financial checks on each invoice"],
  anomalies: ["Anomaly Detection", "Isolation Forest + statistical rules"],
  assistant: ["AI Assistant", "Ask questions answered from your own data"],
  reports: ["Reports", "Monthly and vendor-wise expenses, CSV / Excel / PDF"],
  settings: ["Settings", "Account, AI key, backup and data controls"]
};

const statusBadge = (s) => s === "paid" ? '<span class="badge b-green">Paid</span>' : s === "overdue" ? '<span class="badge b-red">Overdue</span>' : '<span class="badge b-amber">Pending</span>';
const valBadge = (s) => s === "valid" ? '<span class="badge b-green">Valid</span>' : s === "invalid" ? '<span class="badge b-red">Invalid</span>' : '<span class="badge b-amber">Needs Review</span>';
const emptyBox = (title, msg, cta) => '<div class="empty">' + svg("invoices") + '<div style="font-weight:600;color:#64748b;margin-bottom:4px">' + esc(title) + '</div><div style="font-size:12.5px;max-width:380px;margin:0 auto">' + esc(msg) + "</div>" + (cta || "") + "</div>";

/* ============================== sample data ============================== */
function sampleSeed() {
  const seed = [
    ["ABC Technologies Pvt Ltd", "INV-1045", "2026-12-08", "2026-12-20", 10000, 900, 900, 292.5],
    ["Nimbus Cloud Services", "NCS/2026/338", "2026-12-03", "2026-12-18", 24000, 2160, 2160, 0],
    ["Sharma Traders", "ST-882", "2026-11-26", "2026-12-10", 4800, 432, 432, 0],
    ["PixelCraft Studio", "PXC-2026-77", "2026-11-18", "2026-12-02", 15600, 1404, 1404, 0],
    ["LogiTrans Logistics", "LT-4471", "2026-11-09", "2026-11-30", 8900, 801, 801, 0],
    ["GreenLeaf Supplies", "GL-2026-118", "2026-10-24", "2026-11-08", 6400, 576, 576, 0],
    ["ABC Technologies Pvt Ltd", "INV-1012", "2026-10-11", "2026-10-25", 10000, 900, 900, 0],
    ["Nimbus Cloud Services", "NCS/2026/301", "2026-10-02", "2026-10-17", 24000, 0, 0, 4320],
    ["Sharma Traders", "ST-701", "2026-09-15", "2026-09-30", 3900, 351, 351, 0],
    ["Orbit Print House", "OPH-2291", "2026-09-04", "2026-09-19", 2250, 202.5, 202.5, 0],
    ["LogiTrans Logistics", "LT-4102", "2026-08-21", "2026-09-05", 7600, 684, 684, 0],
    ["Vertex Engineering Works", "VEW/2026/19", "2026-08-07", "2026-08-22", 480000, 43200, 43200, 0],
    ["PixelCraft Studio", "PXC-2026-52", "2026-12-05", "2026-12-19", 15600, 1404, 1404, 0],
    ["Sharma Traders", "ST-882", "2026-11-26", "2026-12-10", 4800, 432, 432, 0]
  ];
  return seed.map((r, i) => {
    const gst = r[5] + r[6] + r[7];
    const paid = i % 3 === 0;
    return {
      id: "seed" + i,
      vendor_name: r[0], invoice_number: r[1], invoice_date: r[2], due_date: r[3],
      subtotal: r[4], cgst: r[5], sgst: r[6], igst: r[7],
      total_amount: r2(r[4] + gst), currency: "INR",
      payment_status: paid ? "paid" : "pending",
      items: [{ description: i % 2 ? "Consulting services" : "Professional services", quantity: 1, unit_price: r[4], total_price: r[4] }],
      source: "sample", confidence: 96, file_hash: null, preview: null, ocr_text: null,
      created_at: new Date().toISOString(), is_sample: true
    };
  });
}
function loadSample() {
  if (!APP.user) return;
  const existing = myInvoices().filter((i) => i.is_sample);
  if (existing.length) { toast("Already loaded", "Sample invoices are already present.", "warn"); return; }
  const rows = sampleSeed().map((r) => ({ ...r, id: uid(), userId: APP.user.id }));
  APP.db.invoices.push(...rows);
  saveDb(); recomputeAll();
  toast("Sample data loaded", rows.length + " invoices added through the same pipeline.", "ok");
  IV.go("dashboard");
}

/* ============================== persistence of an invoice ============================== */
function persistInvoice(draft) {
  const others = myInvoices().filter((i) => i.id !== draft.id);
  const dup = findDuplicates(draft, others);
  const merged = { ...draft, duplicate_of: dup.map((d) => d.id) };
  const v = validateInvoice(merged);
  merged.validation_status = v.status;
  merged.validation_checks = v.checks;
  merged.duplicate_matches = dup;
  merged.updated_at = new Date().toISOString();
  if (!merged.created_at) merged.created_at = new Date().toISOString();
  const idx = APP.db.invoices.findIndex((i) => i.id === merged.id);
  if (idx >= 0) APP.db.invoices[idx] = merged; else APP.db.invoices.push(merged);
  saveDb(); recomputeAll();
  return merged;
}
function recomputeAll() {
  if (!APP.user) return;
  const mine = myInvoices();
  const scores = scoreAnomalies(mine);
  mine.forEach((inv) => {
    const s = scores[inv.id] || { score: 0, reasons: [] };
    inv.anomaly_score = s.score;
    inv.anomaly_reasons = s.reasons;
    inv.anomaly_model = s.model;
    if (inv.anomaly_status !== "reviewed") inv.anomaly_status = s.reasons.length ? "flagged" : "clear";
    if (inv.anomaly_status === "reviewed") inv.anomaly_score = s.score;
  });
  saveDb();
}

/* ============================== dashboard ============================== */
function viewDashboard() {
  const inv = myInvoices();
  const s = computeStats(inv);
  if (!inv.length) {
    return '<div class="card pad-lg">' + emptyBox("No invoices yet",
      "Upload an invoice image or PDF, paste invoice text, or load a sample set to explore every feature with real records.",
      '<div class="row" style="justify-content:center;margin-top:16px;gap:8px"><button class="btn btn-primary" onclick="IV.go(\'upload\')">Upload invoice</button><button class="btn btn-ghost" onclick="IV.loadSample()">Load sample data</button></div>') + "</div>";
  }
  const monthly = s.monthly.slice(-8);
  const cards = [
    ["Total Invoices", String(s.total_invoices), "all records", "invoices", ""],
    ["Total Invoice Amount", money(s.total_amount), "across " + s.total_invoices + " invoices", "reports", ""],
    ["Paid Amount", money(s.paid_amount), "settled", "validation", "g"],
    ["Pending Amount", money(s.pending_amount), "awaiting payment", "upload", "a"],
    ["Overdue Invoices", String(s.overdue_count), money(s.overdue_amount) + " overdue", "anomaly", "r"],
    ["Flagged Invoices", String(s.flagged_count), "need manual review", "spark", "s"]
  ];
  let html = '<div class="grid g6">' + cards.map((c) =>
    '<div class="stat"><div class="lb">' + esc(c[0]) + '<span class="ico ' + c[4] + '">' + svg(c[3]) + '</span></div><div class="vl">' + esc(c[1]) + '</div><div class="hn">' + esc(c[2]) + "</div></div>").join("") + "</div>";

  html += '<div class="grid g2" style="margin-top:14px">';
  html += '<div class="card pad"><div class="card-h"><div><h3>Monthly expenses</h3><div class="sub">Invoice totals by month</div></div><span class="badge b-blue">' + monthly.length + " months</span></div>" +
    barChart(monthly.map((m) => ({ label: m.month, value: m.total }))) + "</div>";
  html += '<div class="card pad"><div class="card-h"><div><h3>Vendor-wise spending</h3><div class="sub">Top vendors by invoiced value</div></div></div>' +
    hBarChart(s.vendors.slice(0, 6).map((v) => ({ label: v.vendor, value: v.total }))) + "</div>";
  html += '<div class="card pad"><div class="card-h"><div><h3>Paid vs pending</h3><div class="sub">Invoice count by payment status</div></div></div>' + donutChart(s.status_split) + "</div>";
  html += '<div class="card pad"><div class="card-h"><div><h3>Recent activity</h3><div class="sub">Invoice count captured per month</div></div></div>' +
    lineChart(monthly.map((m) => ({ label: m.month, value: m.count }))) + "</div>";
  html += "</div>";

  const recent = [...s.byId].sort((a, b) => (b.invoice_date || "").localeCompare(a.invoice_date || "")).slice(0, 6);
  html += '<div class="card" style="margin-top:14px"><div class="card-h pad" style="margin:0;padding:16px 20px 10px"><div><h3>Recent invoice activity</h3><div class="sub">Latest records by invoice date</div></div><button class="btn btn-ghost btn-sm" onclick="IV.go(\'invoices\')">View all</button></div><div style="overflow-x:auto"><table><thead><tr><th>Invoice</th><th>Vendor</th><th>Date</th><th class="t-right">Total</th><th>Payment</th><th>Validation</th></tr></thead><tbody>' +
    recent.map((i) => "<tr style=&quot;cursor:pointer&quot; onclick=&quot;IV.openInvoice('" + i.id + "')&quot;><td class=&quot;mono&quot;>" + esc(i.invoice_number || "—") + "</td><td>" + esc(i.vendor_name || "—") + "</td><td>" + fmtDate(i.invoice_date) + '</td><td class="t-right" style="font-weight:650">' + money(i.total_amount, i.currency) + "</td><td>" + statusBadge(i.pstat) + "</td><td>" + valBadge(i.validation_status) + "</td></tr>").join("") +
    "</tbody></table></div></div>";
  return html;
}

/* ============================== upload ============================== */
function viewUpload() {
  let html = '<div class="grid g2" style="grid-template-columns:1.55fr 1fr">';
  html += '<div><div class="card pad">';
  html += '<div class="row" style="gap:6px;margin-bottom:14px"><button class="btn btn-sm ' + (APP.upMode === "ocr" || !APP.upMode ? "btn-primary" : "btn-ghost") + '" onclick="IV.setMode(\'ocr\')">Scan image / PDF</button>' +
    '<button class="btn btn-sm ' + (APP.upMode === "paste" ? "btn-primary" : "btn-ghost") + '" onclick="IV.setMode(\'paste\')">Paste invoice text</button>' +
    '<button class="btn btn-sm ' + (APP.upMode === "manual" ? "btn-primary" : "btn-ghost") + '" onclick="IV.setMode(\'manual\')">Manual entry</button></div>';

  if (!APP.upMode || APP.upMode === "ocr") {
    html += '<div class="drop" id="drop" onclick="byId(\'fileInput\').click()">' +
      '<div class="big">' + svg("upload") + "</div>" +
      '<div style="font-weight:600;font-size:13.5px">Drag &amp; drop invoices here, or click to browse</div>' +
      '<div class="tiny" style="margin-top:4px">JPG · JPEG · PNG · PDF — up to 10 MB each · multiple files supported</div>' +
      '<input type="file" id="fileInput" multiple accept=".jpg,.jpeg,.png,.pdf,image/*,application/pdf" class="hidden" onchange="IV.onFiles(this.files)"></div>';
    html += '<div id="queueBox" style="margin-top:12px">' + renderQueue() + "</div>";
    html += '<div class="row wrap" style="margin-top:12px"><button class="btn btn-primary" onclick="IV.processQueue()" id="procBtn">' + svg("spark") + ' Read &amp; extract</button><button class="btn btn-ghost" onclick="IV.clearQueue()">Clear queue</button><span class="tiny" id="ocrState">' + (window.Tesseract ? "OCR engine loaded" : "OCR engine not loaded — needs internet on first run") + "</span></div>";
  } else if (APP.upMode === "paste") {
    html += '<div><label>Invoice text (copy from email, PDF viewer or any source)</label>' +
      '<textarea id="pasteText" style="min-height:230px;font-family:ui-monospace,monospace;font-size:12px" placeholder="ABC Technologies Pvt Ltd\nGSTIN: 29ABCDE1234F1Z5\nTax Invoice\nInvoice No: INV-1045    Invoice Date: 08/12/2026    Due Date: 20/12/2026\n\nDescription              Qty   Rate      Amount\nLaptop                    1    10000.00   10000.00\n\nSubtotal  10000.00\nCGST 9%   900.00\nSGST 9%   900.00\nGrand Total  11800.00"></textarea></div>' +
      '<div class="row" style="margin-top:12px"><button class="btn btn-primary" onclick="IV.runPaste()">' + svg("spark") + ' Extract fields</button><span class="tiny">Uses the same extraction + validation pipeline as OCR.</span></div>';
  } else {
    html += '<div class="a-info alert" style="margin-bottom:12px">' + svg("file") + "<div>Manual entry opens the editor with empty fields. Validation and duplicate detection still run on save.</div></div>" +
      '<button class="btn btn-primary" onclick="IV.manualEntry()">' + svg("plus") + " Open blank invoice editor</button>";
  }
  html += "</div></div>";

  html += '<div class="card pad" style="height:fit-content"><div class="card-h"><h3>Processing pipeline</h3></div><div class="checks" style="font-size:12.5px">' +
    [["1", "Tesseract OCR", "image → text (eng, LSTM)"], ["2", "PDF rasterise", "pdf.js renders each page"], ["3", "Field extraction", "labels, regex, line-item geometry"], ["4", "Validation", "mandatory, dates, subtotal, GST, total"], ["5", "Duplicates", "SHA-256 hash + bigram similarity"], ["6", "Anomalies", "Isolation Forest + statistical rules"]]
      .map((p) => '<div class="check"><span class="dot d-ok">' + p[0] + "</span><span><b>" + esc(p[1]) + "</b><br><span class=&quot;tiny&quot;>" + esc(p[2]) + "</span></span></div>").join("") +
    "</div><div class=&quot;sep&quot;></div><div class=&quot;tiny&quot;>Extraction never invents values: anything it cannot read stays empty and is flagged for review in the editor.</div></div>";
  return html + "</div>";
}
function renderQueue() {
  if (!APP.queue.length) return "";
  return '<div class="card">' + APP.queue.map((q, i) =>
    '<div class="qitem"><div class="thumb">' + (q.preview ? '<img src="' + q.preview + '" alt="">' : "<span>PDF</span>") + "</div>" +
    '<div class="grow"><div class="spread"><span class="trunc" style="font-size:12.5px;font-weight:600">' + esc(q.name) + '</span><span class="tiny">' + (q.size / 1024).toFixed(0) + " KB</span></div>" +
    '<div class="tiny">' + esc(q.status) + (q.progress ? " · " + q.progress + "%" : "") + '</div><div class="progress"><i style="width:' + (q.progress || 0) + '%"></i></div></div>' +
    '<button class="btn btn-ghost btn-sm" onclick="IV.removeFile(' + i + ')">' + svg("close") + "</button></div>").join("") + "</div>";
}

/* ============================== invoices table ============================== */
function filteredInvoices() {
  let rows = myInvoices().map((i) => ({ ...i, pstat: paymentStatusOf(i) }));
  const f = APP.filters;
  if (f.q) { const q = f.q.toLowerCase(); rows = rows.filter((i) => [i.vendor_name, i.invoice_number, i.total_amount].join(" ").toLowerCase().includes(q)); }
  if (f.pay) rows = rows.filter((i) => i.pstat === f.pay);
  if (f.val) rows = rows.filter((i) => (i.validation_status || "review") === f.val);
  if (f.vendor) rows = rows.filter((i) => i.vendor_name === f.vendor);
  if (f.from) rows = rows.filter((i) => (i.invoice_date || "") >= f.from);
  if (f.to) rows = rows.filter((i) => (i.invoice_date || "") <= f.to);
  const { key, dir } = APP.sort;
  rows.sort((a, b) => {
    let x = a[key], y = b[key];
    if (key === "total_amount") { x = Number(x) || 0; y = Number(y) || 0; }
    else { x = String(x || ""); y = String(y || ""); }
    return (x > y ? 1 : x < y ? -1 : 0) * (dir === "asc" ? 1 : -1);
  });
  return rows;
}
function viewInvoices() {
  const all = filteredInvoices();
  const per = 10, pages = Math.max(1, Math.ceil(all.length / per));
  APP.page = Math.min(APP.page, pages);
  const page = all.slice((APP.page - 1) * per, APP.page * per);
  const vendors = [...new Set(myInvoices().map((i) => i.vendor_name).filter(Boolean))].sort();
  const f = APP.filters;
  let html = '<div class="card pad" style="margin-bottom:14px"><div class="row wrap" style="gap:8px">' +
    '<input id="fq" placeholder="Search vendor or invoice no…" style="max-width:250px" value="' + esc(f.q || "") + '" oninput="IV.filter(\'q\',this.value)">' +
    '<select id="fpay" style="max-width:150px" onchange="IV.filter(\'pay\',this.value)"><option value="">All payments</option>' + ["paid", "pending", "overdue"].map((v) => '<option value="' + v + '"' + (f.pay === v ? " selected" : "") + ">" + v[0].toUpperCase() + v.slice(1) + "</option>").join("") + "</select>" +
    '<select style="max-width:160px" onchange="IV.filter(\'val\',this.value)"><option value="">All validation</option>' + [["valid", "Valid"], ["review", "Needs Review"], ["invalid", "Invalid"]].map((v) => '<option value="' + v[0] + '"' + (f.val === v[0] ? " selected" : "") + ">" + v[1] + "</option>").join("") + "</select>" +
    '<select style="max-width:190px" onchange="IV.filter(\'vendor\',this.value)"><option value="">All vendors</option>' + vendors.map((v) => '<option' + (f.vendor === v ? " selected" : "") + ">" + esc(v) + "</option>").join("") + "</select>" +
    '<input type="date" style="max-width:150px" value="' + (f.from || "") + '" onchange="IV.filter(\'from\',this.value)" title="From date">' +
    '<input type="date" style="max-width:150px" value="' + (f.to || "") + '" onchange="IV.filter(\'to\',this.value)" title="To date">' +
    '<button class="btn btn-ghost btn-sm" onclick="IV.clearFilters()">Reset</button>' +
    '<span style="margin-left:auto" class="tiny">' + all.length + " record" + (all.length === 1 ? "" : "s") + "</span></div></div>";

  if (!all.length) return html + '<div class="card pad-lg">' + emptyBox("No invoices match", "Adjust the filters, or upload a new invoice to get started.", '<div style="margin-top:14px"><button class="btn btn-primary" onclick="IV.go(\'upload\')">Upload invoice</button></div>') + "</div>";

  const th = (key, label, cls) => '<th class="' + (cls || "") + '" style="cursor:pointer" onclick="IV.sortBy(\'' + key + '\')">' + label + (APP.sort.key === key ? (APP.sort.dir === "asc" ? " ▲" : " ▼") : "") + "</th>";
  html += '<div class="card" style="overflow-x:auto"><table><thead><tr>' + th("invoice_number", "Invoice no") + th("vendor_name", "Vendor") + th("invoice_date", "Invoice date") + th("due_date", "Due date") + th("total_amount", "Total", "t-right") + "<th>Payment</th><th>Validation</th><th>Flags</th><th class=&quot;t-right&quot;>Actions</th></tr></thead><tbody>" +
    page.map((i) => "<tr><td class=&quot;mono&quot;>" + esc(i.invoice_number || "—") + "</td><td><div class=&quot;trunc&quot; style=&quot;max-width:190px&quot;>" + esc(i.vendor_name || "—") + (i.is_sample ? ' <span class="tag">demo</span>' : "") + "</div></td><td>" + fmtDate(i.invoice_date) + "</td><td>" + fmtDate(i.due_date) + '</td><td class="t-right" style="font-weight:650">' + money(i.total_amount, i.currency) + "</td><td>" + statusBadge(i.pstat) + "</td><td>" + valBadge(i.validation_status) + "</td><td>" +
      (i.duplicate_of && i.duplicate_of.length ? '<span class="badge b-amber" title="Possible duplicate">dup</span> ' : "") +
      (i.anomaly_status === "flagged" ? '<span class="badge b-red">anomaly</span>' : i.anomaly_status === "reviewed" ? '<span class="badge b-slate">reviewed</span>' : "") +
      '</td><td class="t-right"><div class="row" style="justify-content:flex-end;gap:4px">' +
      '<button class="btn btn-ghost btn-sm" onclick="IV.openInvoice(\'' + i.id + '\')" title="View">' + svg("eye") + "</button>" +
      '<button class="btn btn-ghost btn-sm" onclick="IV.editInvoice(\'' + i.id + '\')" title="Edit">' + svg("edit") + "</button>" +
      '<button class="btn btn-ghost btn-sm" onclick="IV.delInvoice(\'' + i.id + '\')" title="Delete">' + svg("trash") + "</button></div></td></tr>").join("") +
    "</tbody></table></div>";

  html += '<div class="row" style="margin-top:12px;justify-content:space-between"><span class="tiny">Page ' + APP.page + " of " + pages + "</span><div class=&quot;row&quot; style=&quot;gap:6px&quot;>" +
    '<button class="btn btn-ghost btn-sm" ' + (APP.page <= 1 ? "disabled" : "") + ' onclick="IV.setPage(' + (APP.page - 1) + ')">Previous</button>' +
    '<button class="btn btn-ghost btn-sm" ' + (APP.page >= pages ? "disabled" : "") + ' onclick="IV.setPage(' + (APP.page + 1) + ')">Next</button></div></div>';
  return html;
}

/* ============================== invoice editor / detail ============================== */
function openEditor(draft, opts) {
  opts = opts || {};
  APP.draft = JSON.parse(JSON.stringify(draft));
  APP.draftRef = opts.isNew ? "new" : "existing";
  const d = APP.draft;
  const dup = d.duplicate_matches || findDuplicates(d, myInvoices());
  const items = d.items || [];

  let left = "";
  if (d.preview) left = '<div class="preview-box"><img src="' + d.preview + '" alt="Invoice preview"></div>';
  else if (d.ocr_text) left = '<div class="preview-box" style="display:block;align-items:flex-start"><pre style="font-size:11px;line-height:1.5;white-space:pre-wrap;margin:0;color:#475569;max-height:600px;overflow:auto">' + esc(d.ocr_text) + "</pre></div>";
  else left = '<div class="preview-box" style="flex-direction:column;gap:8px;color:#94a3b8;font-size:12.5px">' + svg("file") + "<div>No file preview for manual entries</div></div>";

  const field = (id, label, val, type) => '<div><label>' + label + '</label><input id="' + id + '" type="' + (type || "text") + '" value="' + esc(val == null ? "" : val) + '"></div>';
  const itemsHtml = items.length ? items.map((it, i) =>
    '<tr><td><input value="' + esc(it.description) + '" oninput="IV.itemEdit(' + i + ',\'description\',this.value)" style="min-width:150px"></td>' +
    '<td><input type="number" step="0.01" value="' + (it.quantity ?? "") + '" oninput="IV.itemEdit(' + i + ',\'quantity\',this.value)" style="width:70px"></td>' +
    '<td><input type="number" step="0.01" value="' + (it.unit_price ?? "") + '" oninput="IV.itemEdit(' + i + ',\'unit_price\',this.value)" style="width:95px"></td>' +
    '<td><input type="number" step="0.01" value="' + (it.total_price ?? "") + '" oninput="IV.itemEdit(' + i + ',\'total_price\',this.value)" style="width:100px"></td>' +
    '<td class="t-right"><button class="btn btn-ghost btn-sm" onclick="IV.delItem(' + i + ')">' + svg("trash") + "</button></td></tr>").join("") :
    '<tr><td colspan="5" class="tiny" style="text-align:center;padding:14px">No line items extracted — add them below or leave empty.</td></tr>';

  const dupHtml = dup.length ? '<div class="a-warn alert" style="margin-top:12px">' + svg("anomaly") + "<div><b>Possible duplicate detected</b><br>" + dup.map((x) => esc(x.vendor || "?") + " · " + esc(x.number || "?") + " · " + fmtDate(x.date) + " · " + money(x.total) + " (" + x.score + "% match — " + esc(x.reasons.join(", ")) + ")").join("<br>") + "<br>Nothing is deleted automatically — review and decide.</div></div>" : "";

  const html = '<div class="overlay" onclick="if(event.target===this)IV.closeModal()"><div class="modal">' +
    '<div class="modal-head"><div class="ico">' + svg("invoices") + '</div><div class="grow"><div style="font-weight:650;font-size:14px">' + (opts.isNew ? "Review extracted invoice" : "Invoice " + esc(d.invoice_number || "")) + '</div><div class="tiny">Edit any field before saving — extraction confidence ' + (d.confidence != null ? d.confidence + "%" : "n/a") + "</div></div>" +
    '<button class="btn btn-ghost btn-sm" onclick="IV.closeModal()">' + svg("close") + "</button></div>" +
    '<div class="modal-body"><div class="split"><div>' + left + '</div><div>' +
    '<div class="grid g2">' + field("f_vendor", "Vendor name", d.vendor_name) + field("f_number", "Invoice number", d.invoice_number) +
    field("f_idate", "Invoice date", d.invoice_date, "date") + field("f_ddate", "Due date", d.due_date, "date") +
    field("f_sub", "Subtotal", d.subtotal, "number") + field("f_cur", "Currency", d.currency || "INR") +
    field("f_cgst", "CGST", d.cgst, "number") + field("f_sgst", "SGST", d.sgst, "number") +
    field("f_igst", "IGST", d.igst, "number") + field("f_total", "Total amount", d.total_amount, "number") + "</div>" +
    '<div style="margin-top:12px"><label>Payment status</label><select id="f_pay"><option value="pending"' + (d.payment_status !== "paid" ? " selected" : "") + '>Pending</option><option value="paid"' + (d.payment_status === "paid" ? " selected" : "") + ">Paid</option></select></div>" +
    '<div class="sep"></div><div class="spread"><b style="font-size:12.5px">Line items</b><button class="btn btn-ghost btn-sm" onclick="IV.addItem()">' + svg("plus") + " Add row</button></div>" +
    '<div style="overflow-x:auto"><table style="margin-top:6px"><thead><tr><th>Description</th><th>Qty</th><th>Unit price</th><th>Total</th><th></th></tr></thead><tbody>' + itemsHtml + "</tbody></table></div>" +
    (d.gstin ? '<div class="kv" style="margin-top:10px"><span class="k">GSTIN</span><span class="v mono">' + esc(d.gstin) + "</span></div>" : "") +
    (d.notes && d.notes.length ? '<div class="tiny" style="margin-top:8px">' + d.notes.map(esc).join("<br>") + "</div>" : "") +
    dupHtml +
    '<div class="sep"></div><div id="liveChecks">' + liveChecks(d) + "</div>" +
    "</div></div></div>" +
    '<div class="modal-foot"><button class="btn btn-ghost" onclick="IV.closeModal()">Cancel</button>' +
    (opts.isNew ? "" : '<button class="btn btn-ghost" onclick="IV.togglePaid(\'' + d.id + '\')">' + svg("check") + " Toggle paid</button>") +
    '<button class="btn btn-primary" onclick="IV.saveDraft()">' + svg("check") + " Save invoice</button></div></div></div>";
  byId("modalRoot").innerHTML = html;
}
function liveChecks(inv) {
  const v = validateInvoice(inv);
  return '<div class="spread" style="margin-bottom:8px"><b style="font-size:12.5px">Validation</b>' + valBadge(v.status) + '</div><div class="checks">' +
    v.checks.map((c) => '<div class="check"><span class="dot ' + (c.status === "ok" ? "d-ok" : c.status === "warn" ? "d-warn" : "d-fail") + '">' + (c.status === "ok" ? "✓" : c.status === "warn" ? "!" : "×") + "</span><span>" + esc(c.message) + "</span></div>").join("") + "</div>";
}
function readDraftFromForm() {
  const d = APP.draft;
  d.vendor_name = byId("f_vendor").value.trim() || null;
  d.invoice_number = byId("f_number").value.trim() .toUpperCase() || null;
  d.invoice_date = byId("f_idate").value || null;
  d.due_date = byId("f_ddate").value || null;
  d.subtotal = num(byId("f_sub").value);
  d.currency = (byId("f_cur").value || "INR").toUpperCase();
  d.cgst = num(byId("f_cgst").value);
  d.sgst = num(byId("f_sgst").value);
  d.igst = num(byId("f_igst").value);
  d.total_amount = num(byId("f_total").value);
  d.payment_status = byId("f_pay").value;
  d.items = (d.items || []).map((it) => ({ description: it.description, quantity: num(it.quantity), unit_price: num(it.unit_price), total_price: num(it.total_price) }));
  return d;
}

/* ============================== validation page ============================== */
function viewValidation() {
  const rows = myInvoices().map((i) => ({ ...i, v: validateInvoice(i) }));
  const counts = { valid: 0, review: 0, invalid: 0 };
  rows.forEach((r) => counts[r.v.status]++);
  let html = '<div class="grid g3" style="margin-bottom:14px">' +
    [["Valid", counts.valid, "g", "All financial checks passed"], ["Needs Review", counts.review, "a", "Warnings that need a human decision"], ["Invalid", counts.invalid, "r", "Blocking errors found"]]
      .map((c) => '<div class="stat"><div class="lb">' + c[0] + '<span class="ico ' + c[2] + '">' + svg("validation") + '</span></div><div class="vl">' + c[1] + '</div><div class="hn">' + c[3] + "</div></div>").join("") + "</div>";
  if (!rows.length) return html + '<div class="card pad-lg">' + emptyBox("Nothing to validate yet", "Upload an invoice and the rule engine will check dates, totals, GST and line items automatically.", '<div style="margin-top:14px"><button class="btn btn-primary" onclick="IV.go(\'upload\')">Upload invoice</button></div>') + "</div>";
  html += '<div class="card" style="overflow-x:auto"><table><thead><tr><th>Invoice</th><th>Vendor</th><th class="t-right">Total</th><th>Status</th><th>Primary finding</th><th class="t-right"></th></tr></thead><tbody>' +
    rows.sort((a, b) => (a.v.status === "invalid" ? -1 : 1)).map((r) => {
      const first = r.v.checks.find((c) => c.status === "fail") || r.v.checks.find((c) => c.status === "warn") || r.v.checks[0];
      return "<tr><td class=&quot;mono&quot;>" + esc(r.invoice_number || "—") + "</td><td>" + esc(r.vendor_name || "—") + '</td><td class="t-right" style="font-weight:650">' + money(r.total_amount, r.currency) + "</td><td>" + valBadge(r.v.status) + '</td><td class="trunc" style="max-width:320px;color:#475569">' + esc(first ? first.message : "—") + '</td><td class="t-right"><button class="btn btn-ghost btn-sm" onclick="IV.showChecks(\'' + r.id + '\')">Details</button></td></tr>';
    }).join("") + "</tbody></table></div>";
  return html;
}
function showChecks(id) {
  const inv = myInvoices().find((i) => i.id === id);
  if (!inv) return;
  const v = validateInvoice(inv);
  const html = '<div class="overlay" onclick="if(event.target===this)IV.closeModal()"><div class="modal" style="max-width:640px">' +
    '<div class="modal-head"><div class="grow"><div style="font-weight:650">Validation · ' + esc(inv.invoice_number || "invoice") + '</div><div class="tiny">' + esc(inv.vendor_name || "") + " · " + money(inv.total_amount, inv.currency) + "</div></div>" + valBadge(v.status) + '<button class="btn btn-ghost btn-sm" onclick="IV.closeModal()">' + svg("close") + "</button></div>" +
    '<div class="modal-body"><div class="checks">' + v.checks.map((c) => '<div class="check"><span class="dot ' + (c.status === "ok" ? "d-ok" : c.status === "warn" ? "d-warn" : "d-fail") + '">' + (c.status === "ok" ? "✓" : c.status === "warn" ? "!" : "×") + "</span><span>" + esc(c.message) + "</span></div>").join("") + "</div></div>" +
    '<div class="modal-foot"><button class="btn btn-ghost" onclick="IV.closeModal()">Close</button><button class="btn btn-primary" onclick="IV.editInvoice(\'' + id + '\')">Fix in editor</button></div></div></div>';
  byId("modalRoot").innerHTML = html;
}

/* ============================== anomalies ============================== */
function viewAnomalies() {
  const mine = myInvoices();
  const scored = mine.map((i) => ({ ...i, s: { score: i.anomaly_score || 0, reasons: i.anomaly_reasons || [] } }));
  const flagged = scored.filter((i) => i.s.reasons.length && i.anomaly_status !== "reviewed").sort((a, b) => b.s.score - a.s.score);
  const reviewed = scored.filter((i) => i.anomaly_status === "reviewed");
  const model = mine.length >= 8 ? "Isolation Forest (60 trees) + statistical rules" : "Rule-based (needs 8+ invoices to train a forest)";
  const badges = ['<span class="badge b-red">' + flagged.length + ' flagged</span>', '<span class="badge b-slate">' + reviewed.length + ' reviewed</span>', '<button class="btn btn-ghost btn-sm" onclick="IV.recompute()">Re-run detection</button>'].join("");
  let html = '<div class="card pad" style="margin-bottom:14px"><div class="spread wrap" style="gap:10px"><div><div style="font-weight:650;font-size:13.5px">Detection engine</div><div class="tiny" style="margin-top:2px">' + model + ' &middot; ' + mine.length + ' invoices in the training window</div></div><div class="row" style="gap:6px">' + badges + '</div></div></div>';
  if (!mine.length) return html + '<div class="card pad-lg">' + emptyBox("No invoices to analyse", "Anomaly detection needs invoice history. Upload a few invoices, or load the sample set.", '<div style="margin-top:14px"><button class="btn btn-ghost" onclick="IV.loadSample()">Load sample data</button></div>') + "</div>";
  if (!flagged.length) return html + '<div class="alert a-ok">' + svg("check") + "<div><b>No anomalies right now.</b><br>Every invoice sits inside the expected range for your vendors and history.</div></div>";

  html += flagged.map((i) => '<div class="card pad" style="margin-bottom:10px"><div class="spread wrap" style="align-items:flex-start"><div class="grow">' +
    '<div class="row" style="gap:8px;flex-wrap:wrap"><b style="font-size:13.5px">' + esc(i.vendor_name || "Unknown vendor") + '</b><span class="mono tiny">' + esc(i.invoice_number || "") + '</span><span class="badge b-red">risk ' + Math.round(i.s.score * 100) + "%</span>" + (i.is_sample ? '<span class="tag">demo</span>' : "") + "</div>" +
    '<div class="tiny" style="margin-top:3px">' + fmtDate(i.invoice_date) + " · " + money(i.total_amount, i.currency) + " · " + (i.anomaly_model === "isolation_forest" ? "Isolation Forest" : "rules") + "</div>" +
    '<div class="checks" style="margin-top:9px">' + i.s.reasons.map((r) => '<div class="check"><span class="dot d-warn">!</span><span>' + esc(r) + "</span></div>").join("") + "</div></div>" +
    '<div class="row" style="gap:6px"><button class="btn btn-ghost btn-sm" onclick="IV.openInvoice(\'' + i.id + '\')">View</button><button class="btn btn-ghost btn-sm" onclick="IV.markReviewed(\'' + i.id + '\')">Mark reviewed</button></div></div></div>').join("");
  html += '<div class="tiny" style="margin-top:6px">An anomaly is a signal for manual review — never an automatic fraud verdict.</div>';
  return html;
}

/* ============================== assistant ============================== */
function assistantAnswer(q) {
  const mine = myInvoices();
  const s = computeStats(mine);
  const t = String(q || "").toLowerCase();
  const thisM = s.monthly[s.monthly.length - 1];
  const prevM = s.monthly[s.monthly.length - 2];
  const nowKey = todayISO().slice(0, 7);
  const cur = s.monthly.find((m) => m.key === nowKey) || { total: 0, count: 0, gst: 0, month: monthLabel(nowKey) };
  const list = (arr) => arr.length ? arr.slice(0, 12).map((i) => "• " + (i.invoice_number || "—") + " · " + (i.vendor_name || "—") + " · " + fmtDate(i.invoice_date) + " · " + money(i.total_amount, i.currency)).join("\n") + (arr.length > 12 ? "\n…and " + (arr.length - 12) + " more" : "") : "None found.";

  if (!mine.length) return "I have no invoices for your account yet. Upload one (or load the sample data) and I can answer spend, vendor, GST, pending and duplicate questions from your real records.";

  if (/(compare|versus|vs\b|last month|previous month)/.test(t) && /month/.test(t)) {
    const a = cur.total, b = prevM ? prevM.total : 0;
    const diff = r2(a - b), pct = b ? ((diff / b) * 100).toFixed(1) : "—";
    return "This month (" + cur.month + "): " + money(a) + " across " + cur.count + " invoices.\nLast month (" + (prevM ? prevM.month : "n/a") + "): " + money(b) + " across " + (prevM ? prevM.count : 0) + " invoices.\nChange: " + money(diff) + (pct !== "—" ? " (" + pct + "%)" : "") + (diff > 0 ? " — spending is up." : diff < 0 ? " — spending is down." : " — flat.");
  }
  if (/gst|tax/.test(t)) {
    const gst = s.gst_total;
    const top = mine.slice().sort((a, b) => ((b.cgst || 0) + (b.sgst || 0) + (b.igst || 0)) - ((a.cgst || 0) + (a.sgst || 0) + (a.igst || 0)))[0];
    return "Total GST recorded: " + money(gst) + " across " + s.total_invoices + " invoices.\nCGST: " + money(sum(mine, (i) => i.cgst)) + "\nSGST: " + money(sum(mine, (i) => i.sgst)) + "\nIGST: " + money(sum(mine, (i) => i.igst)) + "\nHighest tax invoice: " + (top ? (top.invoice_number || "—") + " · " + top.vendor_name + " · " + money((top.cgst || 0) + (top.sgst || 0) + (top.igst || 0)) : "—");
  }
  if (/overdue/.test(t)) {
    const od = mine.filter((i) => paymentStatusOf(i) === "overdue");
    return od.length ? od.length + " overdue invoice(s) totalling " + money(sum(od, (i) => i.total_amount)) + ":\n" + list(od) : "No overdue invoices. Every invoice is either paid or still inside its credit period.";
  }
  if (/pending|unpaid|outstanding/.test(t)) {
    const pd = mine.filter((i) => paymentStatusOf(i) === "pending");
    return pd.length ? pd.length + " pending invoice(s) totalling " + money(sum(pd, (i) => i.total_amount)) + ":\n" + list(pd) : "Nothing pending — all invoices are paid or overdue.";
  }
  if (/duplicate|dup\b/.test(t)) {
    const d = mine.filter((i) => i.duplicate_of && i.duplicate_of.length);
    return d.length ? d.length + " invoice(s) look like duplicates:\n" + list(d) + "\nThey are flagged only — nothing was deleted." : "No duplicates detected. I compare file SHA-256 hashes plus vendor / invoice-number / date / amount similarity.";
  }
  if (/anomal|flag|unusual|fraud/.test(t)) {
    const f = mine.filter((i) => (i.anomaly_reasons || []).length && i.anomaly_status !== "reviewed");
    return f.length ? f.length + " invoice(s) are flagged for review:\n" + f.slice(0, 10).map((i) => "• " + (i.invoice_number || "—") + " · " + (i.vendor_name || "—") + " · " + money(i.total_amount, i.currency) + " — " + i.anomaly_reasons[0]).join("\n") : "No anomalies currently flagged.";
  }
  let m = t.match(/(?:from|vendor|supplier)\s+(?:called\s+|named\s+)?(.{3,40})/);
  if (m || /vendor/.test(t)) {
    if (m) {
      const needle = m[1].replace(/[?.!]/g, "").trim();
      const hits = mine.filter((i) => (i.vendor_name || "").toLowerCase().includes(needle));
      if (hits.length) return hits.length + " invoice(s) from “" + needle + "” totalling " + money(sum(hits, (i) => i.total_amount)) + ":\n" + list(hits);
    }
    const top = s.vendors[0];
    if (top) {
      let out = "Highest spending vendor: " + top.vendor + " — " + money(top.total) + " across " + top.count + " invoice(s).\n\nAll vendors:\n";
      out += s.vendors.slice(0, 10).map((v, idx) => (idx + 1) + ". " + v.vendor + " — " + money(v.total) + " (" + v.count + ")").join("\n");
      return out;
    }
  }
  if (/this month|spend|spent|expense|cost/.test(t)) {
    return "This month (" + cur.month + ") you have spent " + money(cur.total) + " across " + cur.count + " invoice(s)" + (cur.gst ? ", including " + money(cur.gst) + " GST" : "") + ".\n\n" + (thisM ? "Latest recorded month in your data: " + thisM.month + " — " + money(thisM.total) : "") + "\nAverage invoice value: " + money(s.avg_amount) + ".";
  }
  if (/how many|count|total invoice/.test(t)) return "You have " + s.total_invoices + " invoice(s) totalling " + money(s.total_amount) + ".\nPaid: " + money(s.paid_amount) + " · Pending: " + money(s.pending_amount) + " · Overdue: " + s.overdue_count + ".";
  if (/largest|biggest|highest invoice/.test(t)) {
    const big = mine.slice().sort((a, b) => (b.total_amount || 0) - (a.total_amount || 0))[0];
    return "Largest invoice: " + (big.invoice_number || "—") + " from " + (big.vendor_name || "—") + " — " + money(big.total_amount, big.currency) + " dated " + fmtDate(big.invoice_date) + ".";
  }
  return "Here is a snapshot you can ask me about:\n• Spend this month: " + money(cur.total) + "\n• Top vendor: " + (s.vendors[0] ? s.vendors[0].vendor + " (" + money(s.vendors[0].total) + ")" : "—") + "\n• Pending: " + money(s.pending_amount) + " · Overdue: " + s.overdue_count + "\n• Total GST: " + money(s.gst_total) + "\n\nTry: “compare this month with last month”, “show all pending invoices”, “total GST”, “invoices from Sharma Traders”, “which invoices are flagged”.";
}
function viewAssistant() {
  const msgs = APP.chat || (APP.chat = [{ role: "bot", text: "Ask me about your invoices. Every figure is computed from your stored records — I never invent numbers.\n\nExamples: “How much did I spend this month?”, “Which vendor has the highest expenses?”, “Show all pending invoices”, “What is my total GST amount?”, “Compare this month with last month”." }]);
  const chips = ["How much did I spend this month?", "Which vendor has the highest expenses?", "Show all pending invoices", "Which invoices are overdue?", "What is my total GST amount?", "Compare this month with last month"];
  return '<div class="card" style="overflow:hidden"><div class="chat"><div class="msgs" id="msgs">' +
    msgs.map((m) => '<div class="msg ' + m.role + '">' + esc(m.text) + "</div>").join("") +
    "</div>" + (APP.chatBusy ? '<div class="chips"><span class="tiny">Thinking…</span></div>' : '<div class="chips">' + chips.map((c) => '<button class="chip" onclick="IV.askChip(this.textContent)">' + esc(c) + "</button>").join("") + "</div>") +
    '<div class="chat-input"><input id="chatInput" placeholder="Ask about your invoices…" onkeydown="if(event.key===\'Enter\')IV.sendChat()"><button class="btn btn-primary" onclick="IV.sendChat()">Send</button></div></div></div>' +
    '<div class="tiny" style="margin-top:8px">Answers are generated by a deterministic engine over your data. Add a Gemini API key in Settings to route the same computed facts through an LLM for richer phrasing — the numbers still come from your records.</div>';
}
async function sendChat(text) {
  const input = byId("chatInput");
  const q = (text || (input && input.value) || "").trim();
  if (!q) return;
  if (input) input.value = "";
  APP.chat.push({ role: "user", text: q });
  APP.chatBusy = true; IV.go("assistant", true);
  const local = assistantAnswer(q);
  let answer = local;
  const key = (APP.user.settings && APP.user.settings.geminiKey) || "";
  if (key) {
    answer = await askGemini(key, q, local).catch((e) => local + "\n\n(Gemini request failed: " + e.message + ")");
  } else {
    await new Promise((r) => setTimeout(r, 260));
  }
  APP.chat.push({ role: "bot", text: answer });
  APP.chatBusy = false; IV.go("assistant", true);
}
async function askGemini(key, question, facts) {
  const model = (APP.user.settings.geminiModel || "gemini-2.0-flash").trim();
  const url = "https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(key);
  const body = {
    contents: [{ role: "user", parts: [{ text: "You are InvoiceVision's assistant. Answer using ONLY the computed facts below. Never invent or estimate a number that is not present. Be concise and businesslike.\n\nCOMPUTED FACTS:\n" + facts + "\n\nQUESTION: " + question }] }],
    generationConfig: { temperature: 0.2, maxOutputTokens: 700 }
  };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 25000);
  try {
    const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: ctrl.signal });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    const txt = (data.candidates && data.candidates[0] && data.candidates[0].content && data.candidates[0].content.parts || []).map((p) => p.text || "").join("").trim();
    return txt || facts;
  } finally { clearTimeout(timer); }
}

/* ============================== reports ============================== */
function reportRows(kind, from, to, vendor) {
  let rows = myInvoices().filter((i) => (!from || (i.invoice_date || "") >= from) && (!to || (i.invoice_date || "") <= to) && (!vendor || i.vendor_name === vendor));
  if (kind === "monthly") {
    const m = {};
    rows.forEach((i) => {
      const k = monthKey(i.invoice_date) || "unknown";
      m[k] = m[k] || { group: monthLabel(k), count: 0, subtotal: 0, cgst: 0, sgst: 0, igst: 0, total: 0 };
      m[k].count++; m[k].subtotal = r2(m[k].subtotal + (i.subtotal || 0)); m[k].cgst = r2(m[k].cgst + (i.cgst || 0));
      m[k].sgst = r2(m[k].sgst + (i.sgst || 0)); m[k].igst = r2(m[k].igst + (i.igst || 0)); m[k].total = r2(m[k].total + (i.total_amount || 0));
    });
    return Object.keys(m).sort().map((k) => m[k]);
  }
  if (kind === "vendor") {
    const v = {};
    rows.forEach((i) => {
      const k = i.vendor_name || "Unknown";
      v[k] = v[k] || { group: k, count: 0, subtotal: 0, cgst: 0, sgst: 0, igst: 0, total: 0 };
      v[k].count++; v[k].subtotal = r2(v[k].subtotal + (i.subtotal || 0)); v[k].cgst = r2(v[k].cgst + (i.cgst || 0));
      v[k].sgst = r2(v[k].sgst + (i.sgst || 0)); v[k].igst = r2(v[k].igst + (i.igst || 0)); v[k].total = r2(v[k].total + (i.total_amount || 0));
    });
    return Object.values(v).sort((a, b) => b.total - a.total);
  }
  return rows.sort((a, b) => (a.invoice_date || "").localeCompare(b.invoice_date || ""));
}
function viewReports() {
  const r = APP.report || (APP.report = { kind: "monthly", from: "", to: "", vendor: "" });
  const vendors = [...new Set(myInvoices().map((i) => i.vendor_name).filter(Boolean))].sort();
  const rows = reportRows(r.kind, r.from, r.to, r.vendor);
  const total = r2(sum(rows, (x) => x.total));
  const gst = r2(sum(rows, (x) => (x.cgst || 0) + (x.sgst || 0) + (x.igst || 0)));

  let html = '<div class="card pad no-print" style="margin-bottom:14px"><div class="row wrap" style="gap:8px">' +
    '<select style="max-width:190px" onchange="IV.setReport(\'kind\',this.value)">' + [["monthly", "Monthly expense report"], ["vendor", "Vendor-wise report"], ["detailed", "Invoice-level detail"]].map((k) => '<option value="' + k[0] + '"' + (r.kind === k[0] ? " selected" : "") + ">" + k[1] + "</option>").join("") + "</select>" +
    '<input type="date" value="' + r.from + '" onchange="IV.setReport(\'from\',this.value)" title="From">' +
    '<input type="date" value="' + r.to + '" onchange="IV.setReport(\'to\',this.value)" title="To">' +
    '<select style="max-width:200px" onchange="IV.setReport(\'vendor\',this.value)"><option value="">All vendors</option>' + vendors.map((v) => '<option' + (r.vendor === v ? " selected" : "") + ">" + esc(v) + "</option>").join("") + "</select>" +
    '<button class="btn btn-ghost btn-sm" onclick="IV.approveReport">' + "" + '</button>' +
    '<span style="margin-left:auto"></span><button class="btn btn-ghost btn-sm" onclick="IV.exportCsv()">' + svg("down") + ' CSV</button><button class="btn btn-ghost btn-sm" onclick="IV.exportXls()">' + svg("down") + ' Excel</button><button class="btn btn-primary btn-sm" onclick="IV.printReport()">' + svg("print") + " PDF / Print</button></div></div>";

  if (!rows.length) return html + '<div class="card pad-lg">' + emptyBox("No records for this filter", "Widen the date range or clear the vendor filter.", "") + "</div>";

  const head = r.kind === "detailed"
    ? '<tr><th>Invoice</th><th>Vendor</th><th>Date</th><th>Due</th><th class="t-right">Subtotal</th><th class="t-right">CGST</th><th class="t-right">SGST</th><th class="t-right">IGST</th><th class="t-right">Total</th><th>Status</th></tr>'
    : '<tr><th>' + (r.kind === "monthly" ? "Month" : "Vendor") + '</th><th class="t-right">Invoices</th><th class="t-right">Subtotal</th><th class="t-right">CGST</th><th class="t-right">SGST</th><th class="t-right">IGST</th><th class="t-right">Total</th></tr>';
  const body = r.kind === "detailed"
    ? rows.map((i) => "<tr><td class=&quot;mono&quot;>" + esc(i.invoice_number || "—") + "</td><td>" + esc(i.vendor_name || "—") + "</td><td>" + fmtDate(i.invoice_date) + "</td><td>" + fmtDate(i.due_date) + '</td><td class="t-right">' + money(i.subtotal, i.currency) + '</td><td class="t-right">' + money(i.cgst) + '</td><td class="t-right">' + money(i.sgst) + '</td><td class="t-right">' + money(i.igst) + '</td><td class="t-right" style="font-weight:650">' + money(i.total_amount, i.currency) + "</td><td>" + statusBadge(paymentStatusOf(i)) + "</td></tr>").join("")
    : rows.map((x) => "<tr><td style=&quot;font-weight:600&quot;>" + esc(x.group) + '</td><td class="t-right">' + x.count + '</td><td class="t-right">' + money(x.subtotal) + '</td><td class="t-right">' + money(x.cgst) + '</td><td class="t-right">' + money(x.sgst) + '</td><td class="t-right">' + money(x.igst) + '</td><td class="t-right" style="font-weight:650">' + money(x.total) + "</td></tr>").join("");

  html += '<div class="card pad" id="reportPrint"><div class="spread" style="margin-bottom:14px"><div><div style="font-weight:700;font-size:15px">InvoiceVision — ' + (r.kind === "monthly" ? "Monthly expense report" : r.kind === "vendor" ? "Vendor-wise expense report" : "Invoice detail report") + '</div><div class="tiny">Generated ' + new Date().toLocaleString("en-GB") + " · " + (r.from || "all time") + " → " + (r.to || "today") + (r.vendor ? " · " + esc(r.vendor) : "") + "</div></div>" +
    '<div style="text-align:right"><div style="font-size:19px;font-weight:700">' + money(total) + '</div><div class="tiny">total invoiced · GST ' + money(gst) + " · " + rows.length + " row(s)</div></div></div>" +
    '<div style="overflow-x:auto"><table><thead>' + head + '</thead><tbody>' + body + '</tbody><tfoot><tr style="background:#f8fafc;font-weight:700"><td>Total</td><td class="t-right">' + (r.kind === "detailed" ? "" : sum(rows, (x) => x.count)) + '</td><td class="t-right">' + money(sum(rows, (x) => x.subtotal || 0)) + '</td><td class="t-right">' + money(sum(rows, (x) => x.cgst || 0)) + '</td><td class="t-right">' + money(sum(rows, (x) => x.sgst || 0)) + '</td><td class="t-right">' + money(sum(rows, (x) => x.igst || 0)) + '</td><td class="t-right">' + money(total) + "</td>" + (r.kind === "detailed" ? "<td></td>" : "") + "</tr></tfoot></table></div></div>";
  return html;
}
function reportCsv() {
  const r = APP.report;
  const rows = reportRows(r.kind, r.from, r.to, r.vendor);
  let head, lines;
  if (r.kind === "detailed") {
    head = ["Invoice No", "Vendor", "Invoice Date", "Due Date", "Subtotal", "CGST", "SGST", "IGST", "Total", "Currency", "Payment", "Validation"];
    lines = rows.map((i) => [i.invoice_number, i.vendor_name, i.invoice_date, i.due_date, i.subtotal, i.cgst, i.sgst, i.igst, i.total_amount, i.currency, paymentStatusOf(i), i.validation_status]);
  } else {
    head = [r.kind === "monthly" ? "Month" : "Vendor", "Invoices", "Subtotal", "CGST", "SGST", "IGST", "Total"];
    lines = rows.map((x) => [x.group, x.count, x.subtotal, x.cgst, x.sgst, x.igst, x.total]);
  }
  const q = (v) => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
  return [head.map(q).join(",")].concat(lines.map((l) => l.map(q).join(","))).join("\r\n");
}
function download(name, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 500);
}

/* ============================== settings ============================== */
function viewSettings() {
  const u = APP.user;
  const bytes = new Blob([JSON.stringify(APP.db)]).size;
  return '<div class="grid g2">' +
    '<div class="card pad"><div class="card-h"><h3>Profile</h3></div>' +
    '<div><label>Full name</label><input id="s_name" value="' + esc(u.name) + '"></div>' +
    '<div style="margin-top:10px"><label>Email (login id)</label><input value="' + esc(u.email) + '" disabled></div>' +
    '<div class="row" style="margin-top:12px"><button class="btn btn-primary btn-sm" onclick="IV.saveProfile()">Save profile</button></div>' +
    '<div class="sep"></div><div class="card-h"><h3>Change password</h3></div>' +
    '<div class="grid g2"><div><label>Current</label><input id="s_cur" type="password"></div><div><label>New (min 8)</label><input id="s_new" type="password"></div></div>' +
    '<div class="row" style="margin-top:12px"><button class="btn btn-ghost btn-sm" onclick="IV.savePassword()">Update password</button></div></div>' +

    '<div class="card pad"><div class="card-h"><h3>AI assistant (optional)</h3></div>' +
    '<div class="a-info alert" style="margin-bottom:12px">' + svg("spark") + "<div>The assistant works fully offline with a deterministic engine. A Gemini key only improves phrasing — the numbers always come from your records.</div></div>" +
    '<div><label>Gemini API key</label><input id="s_key" type="password" placeholder="AIza…" value="' + esc(u.settings.geminiKey || "") + '"></div>' +
    '<div style="margin-top:10px"><label>Model</label><input id="s_model" value="' + esc(u.settings.geminiModel || "gemini-2.0-flash") + '"></div>' +
    '<div class="row" style="margin-top:12px"><button class="btn btn-primary btn-sm" onclick="IV.saveAi()">Save AI settings</button></div>' +
    '<div class="sep"></div><div class="card-h"><h3>Data</h3></div>' +
    '<div class="kv"><span class="k">Stored records</span><span class="v">' + myInvoices().length + " invoices</span></div>" +
    '<div class="kv"><span class="k">Local storage used</span><span class="v">' + (bytes / 1024).toFixed(0) + " KB</span></div>" +
    '<div class="tiny" style="margin-top:6px">Everything lives in this browser only. Export a backup before clearing site data.</div>' +
    '<div class="row wrap" style="margin-top:12px;gap:6px"><button class="btn btn-ghost btn-sm" onclick="IV.backup()">' + svg("down") + ' Backup JSON</button>' +
    '<button class="btn btn-ghost btn-sm" onclick="byId(\'restoreFile\').click()">Restore backup</button>' +
    '<input type="file" id="restoreFile" accept=".json,application/json" class="hidden" onchange="IV.restore(this.files[0])">' +
    '<button class="btn btn-ghost btn-sm" onclick="IV.loadSample()">Load sample data</button>' +
    '<button class="btn btn-danger btn-sm" onclick="IV.wipe()">Delete all invoices</button></div></div>' +
    "</div>";
}

/* ============================== auth screen ============================== */
function renderAuth(mode) {
  const m = mode || APP.authMode || "login";
  const login = m === "login";
  byId("authCard").innerHTML =
    '<h1 class="auth-title">' + (login ? "Sign in" : "Create account") + "</h1>" +
    '<p class="auth-sub">' + (login ? "Access your invoices, validation and analytics." : "Your workspace is created locally in this browser.") + "</p>" +
    '<form id="authForm" onsubmit="return IV.submitAuth(event,\'' + m + '\')">' +
    (login ? "" : '<div class="field"><label>Full name</label><input id="a_name" placeholder="Ada Sharma" autocomplete="name"></div>') +
    '<div class="field"><label>Email</label><input id="a_email" type="email" placeholder="you@company.com" autocomplete="email"></div>' +
    '<div class="field"><label>Password</label><input id="a_pass" type="password" placeholder="' + (login ? "••••••••" : "Min. 8 characters") + '" autocomplete="' + (login ? "current-password" : "new-password") + '"></div>' +
    (login ? "" : '<div class="field"><label>Confirm password</label><input id="a_pass2" type="password" placeholder="Repeat password"></div>') +
    '<div id="authErr" style="margin-top:12px"></div>' +
    '<button class="btn btn-primary btn-block" type="submit" style="margin-top:16px" id="authBtn">' + (login ? "Sign in" : "Create account") + "</button></form>" +
    '<button class="btn btn-ghost btn-block" style="margin-top:8px" onclick="IV.demo()">Try the demo (no signup)</button>' +
    '<div class="auth-switch">' + (login ? "No account? " : "Already registered? ") + '<button class="link-btn" onclick="IV.authMode(\'' + (login ? "register" : "login") + '\')">' + (login ? "Create one" : "Sign in") + "</button></div>";
  setTimeout(() => { const el = byId(login ? "a_email" : "a_name"); if (el) el.focus(); }, 40);
}
function authError(msg) {
  const box = byId("authErr");
  if (box) box.innerHTML = '<div class="alert a-err">' + svg("anomaly") + "<div>" + esc(msg) + "</div></div>";
}

/* ============================== shell ============================== */
function renderNav() {
  const inv = myInvoices();
  const s = computeStats(inv);
  const badges = { invoices: s.total_invoices, validation: inv.filter((i) => (i.validation_status || "review") !== "valid").length, anomalies: s.flagged_count };
  byId("nav").innerHTML = NAV.map((n) => '<button class="nav-item ' + (APP.route === n[0] ? "active" : "") + '" onclick="IV.go(\'' + n[0] + '\')">' + svg(n[2]) + "<span>" + n[1] + "</span>" + (badges[n[0]] ? '<span class="nav-badge">' + badges[n[0]] + "</span>" : "") + "</button>").join("");
  byId("sideName").textContent = APP.user.name;
  byId("sideEmail").textContent = APP.user.email;
}
function render() {
  if (!APP.user) return;
  const meta = META[APP.route] || META.dashboard;
  byId("pageTitle").textContent = meta[0];
  byId("pageSub").textContent = meta[1];
  renderNav();
  const views = { dashboard: viewDashboard, upload: viewUpload, invoices: viewInvoices, validation: viewValidation, anomalies: viewAnomalies, assistant: viewAssistant, reports: viewReports, settings: viewSettings };
  byId("view").innerHTML = (views[APP.route] || viewDashboard)();
  if (APP.route === "upload") bindDrop();
  if (APP.route === "assistant") { const m = byId("msgs"); if (m) m.scrollTop = m.scrollHeight; }
}
function startApp() {
  byId("authScreen").classList.add("hidden");
  byId("app").classList.remove("hidden");
  recomputeAll();
  render();
}
function bindDrop() {
  const d = byId("drop");
  if (!d) return;
  ["dragenter", "dragover"].forEach((ev) => d.addEventListener(ev, (e) => { e.preventDefault(); d.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => d.addEventListener(ev, (e) => { e.preventDefault(); d.classList.remove("over"); }));
  d.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) IV.onFiles(e.dataTransfer.files); });
}

/* ============================== public API ============================== */
const IV = {
  go(route, silent) { APP.route = route; byId("sidebar").classList.remove("open"); if (!silent) window.scrollTo(0, 0); render(); },
  toggleSidebar() { byId("sidebar").classList.toggle("open"); },
  authMode(m) { APP.authMode = m; renderAuth(m); },
  async submitAuth(e, mode) {
    e.preventDefault();
    const btn = byId("authBtn"); btn.disabled = true; btn.innerHTML = '<span class="spin"></span> Working…';
    try {
      let res;
      if (mode === "login") res = await login(byId("a_email").value, byId("a_pass").value);
      else {
        if (byId("a_pass").value !== byId("a_pass2").value) res = { ok: false, error: "Passwords do not match." };
        else res = await register(byId("a_name").value, byId("a_email").value, byId("a_pass").value);
      }
      if (res.ok) { startApp(); toast("Welcome", "Signed in as " + APP.user.email, "ok"); }
      else { authError(res.error); }
    } catch (err) { authError(err.message || "Unexpected error."); }
    if (byId("authBtn")) { byId("authBtn").disabled = false; byId("authBtn").textContent = mode === "login" ? "Sign in" : "Create account"; }
    return false;
  },
  logout() { clearSession(); APP.user = null; APP.chat = null; byId("app").classList.add("hidden"); byId("authScreen").classList.remove("hidden"); renderAuth("login"); },
  loadSample() { loadSample(); },
  demo() { startDemo(); },
  setMode(m) { APP.upMode = m; render(); },
  onFiles(files) {
    const ok = ["jpg", "jpeg", "png", "pdf"];
    let rejected = [];
    Array.from(files).forEach((f) => {
      const ext = (f.name.split(".").pop() || "").toLowerCase();
      if (!ok.includes(ext)) { rejected.push(f.name + " — unsupported type"); return; }
      if (f.size > 10 * 1024 * 1024) { rejected.push(f.name + " — over 10 MB"); return; }
      APP.queue.push({ id: uid(), file: f, name: f.name, size: f.size, status: "queued", progress: 0, preview: null, ext });
    });
    if (rejected.length) toast("Some files skipped", rejected.join(", "), "warn");
    render();
    APP.queue.forEach((q) => { if (q.ext !== "pdf" && !q.preview) makePreview(q); });
  },
  removeFile(i) { APP.queue.splice(i, 1); render(); },
  clearQueue() { APP.queue = []; render(); },
  async processQueue() {
    if (!APP.queue.length) { toast("Nothing queued", "Add an image or PDF first.", "warn"); return; }
    if (!window.Tesseract) { toast("OCR unavailable", "The OCR library could not load. Check your internet connection, or use Paste text / Manual entry.", "err"); return; }
    const btn = byId("procBtn"); if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spin"></span> Reading…'; }
    try {
      for (const q of APP.queue) {
        if (q.done) continue;
        q.status = "reading"; q.progress = 5; render();
        try {
          let text = "";
          if (q.ext === "pdf") text = await ocrPdf(q);
          else text = await ocrImage(q, (p) => { q.progress = 5 + Math.round(p * 0.85); const el = document.querySelector(".qitem .progress > i"); if (el) el.style.width = q.progress + "%"; });
          q.text = text; q.status = "extracted"; q.progress = 100;
          q.hash = await fileHash(q.file);
          q.preview = q.preview || (q.ext !== "pdf" ? await makePreviewData(q) : null);
          q.fields = extractFields(text);
          q.status = "extracted";
        } catch (err) { q.status = "failed: " + err.message; }
        render();
      }
      const done = APP.queue.filter((q) => q.status === "extracted");
      if (!done.length) { toast("Nothing extracted", "OCR returned no usable text. Try Paste text or Manual entry.", "err"); return; }
      const q = done[0];
      const draft = {
        id: uid(), userId: APP.user.id, ...q.fields,
        payment_status: "pending", currency: q.fields.currency || "INR",
        original_file_name: q.name, preview: q.preview, ocr_text: q.text, file_hash: q.hash,
        source: "ocr", created_at: new Date().toISOString()
      };
      if (!draft.total_amount && !draft.vendor_name) { toast("Low confidence", "The scan was hard to read — fill in the fields manually in the editor.", "warn"); }
      openEditor(draft, { isNew: true });
      APP.queue = APP.queue.filter((x) => x.id !== q.id);
    } finally {
      if (byId("procBtn")) { byId("procBtn").disabled = false; byId("procBtn").innerHTML = svg("spark") + " Read &amp; extract"; }
    }
  },
  runPaste() {
    const t = byId("pasteText").value;
    if (!t || t.trim().length < 12) { toast("Nothing to extract", "Paste the invoice text first.", "warn"); return; }
    const fields = extractFields(t);
    const draft = { id: uid(), userId: APP.user.id, ...fields, payment_status: "pending", original_file_name: null, preview: null, ocr_text: t, source: "paste", created_at: new Date().toISOString() };
    openEditor(draft, { isNew: true });
  },
  manualEntry() {
    openEditor({ id: uid(), userId: APP.user.id, vendor_name: null, invoice_number: null, invoice_date: todayISO(), due_date: null, subtotal: null, cgst: null, sgst: null, igst: null, total_amount: null, currency: "INR", items: [], payment_status: "pending", confidence: null, source: "manual", created_at: new Date().toISOString() }, { isNew: true });
  },
  closeModal() { byId("modalRoot").innerHTML = ""; APP.draft = null; },
  itemEdit(i, field, val) { if (!APP.draft.items[i]) return; APP.draft.items[i][field] = field === "description" ? val : num(val); },
  addItem() { APP.draft.items = APP.draft.items || []; APP.draft.items.push({ description: "", quantity: 1, unit_price: null, total_price: null }); const d = APP.draft; const pay = byId("f_pay").value; readDraftFromForm(); APP.draft.payment_status = pay; openEditor(APP.draft, { isNew: true }); },
  delItem(i) { APP.draft.items.splice(i, 1); readDraftFromForm(); openEditor(APP.draft, { isNew: true }); },
  saveDraft() {
    const d = readDraftFromForm();
    if (!d.vendor_name && !d.invoice_number) { toast("Missing basics", "At least a vendor name or invoice number is required.", "warn"); return; }
    const saved = persistInvoice(d);
    byId("modalRoot").innerHTML = ""; APP.draft = null;
    toast("Invoice saved", (saved.invoice_number || "Record") + " · " + saved.validation_status.toUpperCase() + (saved.duplicate_matches && saved.duplicate_matches.length ? " · possible duplicate" : ""), "ok");
    render();
  },
  openInvoice(id) {
    const inv = myInvoices().find((i) => i.id === id);
    if (!inv) return;
    openEditor(inv, { isNew: false });
  },
  editInvoice(id) { this.openInvoice(id); },
  togglePaid(id) {
    const inv = APP.db.invoices.find((i) => i.id === id);
    if (!inv) return;
    inv.payment_status = inv.payment_status === "paid" ? "pending" : "paid";
    saveDb(); render();
    toast("Payment status", (inv.invoice_number || "Invoice") + " marked " + inv.payment_status, "ok");
    byId("modalRoot").innerHTML = "";
  },
  delInvoice(id) {
    const inv = APP.db.invoices.find((i) => i.id === id);
    if (!inv) return;
    if (!confirm("Delete invoice " + (inv.invoice_number || "") + "? This cannot be undone.")) return;
    APP.db.invoices = APP.db.invoices.filter((i) => i.id !== id);
    saveDb(); recomputeAll(); render();
    toast("Deleted", "Invoice removed.", "ok");
  },
  showChecks(id) { showChecks(id); },
  markReviewed(id) {
    const inv = APP.db.invoices.find((i) => i.id === id);
    if (!inv) return;
    inv.anomaly_status = "reviewed"; saveDb(); render();
    toast("Marked reviewed", "Anomaly acknowledged for " + (inv.invoice_number || "invoice"), "ok");
  },
  recompute() { recomputeAll(); render(); toast("Detection re-run", "Anomaly scores recalculated.", "ok"); },
  sortBy(k) { if (APP.sort.key === k) APP.sort.dir = APP.sort.dir === "asc" ? "desc" : "asc"; else APP.sort = { key: k, dir: "asc" }; render(); },
  setPage(p) { APP.page = p; render(); },
  filter(k, v) { APP.filters[k] = v; APP.page = 1; render(); },
  clearFilters() { APP.filters = {}; APP.page = 1; render(); },
  askChip(t) { sendChat(t); },
  sendChat() { sendChat(); },
  setReport(k, v) { APP.report[k] = v; render(); },
  exportCsv() { download("invoicevision-report.csv", reportCsv(), "text/csv;charset=utf-8"); toast("CSV exported", "Saved to your downloads.", "ok"); },
  exportXls() {
    const r = APP.report;
    const rows = reportRows(r.kind, r.from, r.to, r.vendor);
    const head = r.kind === "detailed" ? ["Invoice", "Vendor", "Date", "Due", "Subtotal", "CGST", "SGST", "IGST", "Total", "Status"] : [(r.kind === "monthly" ? "Month" : "Vendor"), "Invoices", "Subtotal", "CGST", "SGST", "IGST", "Total"];
    const body = r.kind === "detailed" ? rows.map((i) => [i.invoice_number, i.vendor_name, i.invoice_date, i.due_date, i.subtotal, i.cgst, i.sgst, i.igst, i.total_amount, paymentStatusOf(i)]) : rows.map((x) => [x.group, x.count, x.subtotal, x.cgst, x.sgst, x.igst, x.total]);
    const html = '<html><head><meta charset="utf-8"></head><body><table border="1"><tr>' + head.map((h) => "<th>" + esc(h) + "</th>").join("") + "</tr>" + body.map((r2row) => "<tr>" + r2row.map((c) => "<td>" + esc(c) + "</td>").join("") + "</tr>").join("") + "</table></body></html>";
    download("invoicevision-report.xls", html, "application/vnd.ms-excel");
    toast("Excel export", "Opens directly in Excel / Sheets.", "ok");
  },
  printReport() {
    const w = window.open("", "_blank");
    if (!w) { toast("Popup blocked", "Allow popups to generate the PDF.", "warn"); return; }
    const content = byId("reportPrint").innerHTML;
    w.document.write('<html><head><title>InvoiceVision report</title><style>body{font-family:Inter,Arial,sans-serif;padding:26px;color:#0f172a}table{width:100%;border-collapse:collapse;font-size:11.5px}th,td{padding:7px 9px;border-bottom:1px solid #e5e7eb;text-align:left}th{background:#f8fafc;font-size:10px;text-transform:uppercase;letter-spacing:.04em;color:#64748b}.tiny{font-size:10.5px;color:#94a3b8}.t-right{text-align:right}</style></head><body>' + content + "</body></html>");
    w.document.close(); setTimeout(() => { w.focus(); w.print(); }, 300);
  },
  saveProfile() { const v = byId("s_name").value.trim(); if (v.length < 2) return toast("Invalid name", "Enter at least 2 characters.", "warn"); APP.user.name = v; saveDb(); renderNav(); toast("Saved", "Profile updated.", "ok"); },
  async savePassword() {
    const res = await changePassword(byId("s_cur").value, byId("s_new").value);
    if (res.ok) { byId("s_cur").value = ""; byId("s_new").value = ""; toast("Password updated", "Use the new password next time.", "ok"); }
    else toast("Not changed", res.error, "err");
  },
  saveAi() { APP.user.settings.geminiKey = byId("s_key").value.trim(); APP.user.settings.geminiModel = byId("s_model").value.trim() || "gemini-2.0-flash"; saveDb(); toast("AI settings saved", APP.user.settings.geminiKey ? "Gemini key stored locally." : "Local engine only.", "ok"); },
  backup() { download("invoicevision-backup.json", JSON.stringify(APP.db, null, 2), "application/json"); toast("Backup created", "JSON file downloaded.", "ok"); },
  restore(file) {
    if (!file) return;
    const fr = new FileReader();
    fr.onload = () => {
      try {
        const data = JSON.parse(fr.result);
        if (!data.users || !data.invoices) throw new Error("Not a valid backup");
        APP.db = data; saveDb();
        toast("Backup restored", data.invoices.length + " invoices imported.", "ok");
        setTimeout(() => location.reload(), 800);
      } catch (e) { toast("Restore failed", e.message, "err"); }
    };
    fr.readAsText(file);
  },
  wipe() {
    if (!confirm("Delete every invoice in this workspace? Users and settings are kept.")) return;
    APP.db.invoices = APP.db.invoices.filter((i) => i.userId !== APP.user.id);
    saveDb(); render();
    toast("Invoices deleted", "Workspace cleared.", "ok");
  }
};
window.IV = IV;
window.byId = byId;

/* ============================== OCR helpers ============================== */
function makePreview(q) {
  if (q.ext === "pdf") return;
  const url = URL.createObjectURL(q.file);
  q.preview = url;
  render();
}
async function makePreviewData(q) {
  try {
    const bitmap = await createImageBitmap(q.file);
    const maxW = 900;
    const scale = Math.min(1, maxW / bitmap.width);
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(bitmap.width * scale);
    canvas.height = Math.round(bitmap.height * scale);
    canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/jpeg", 0.62);
  } catch { return null; }
}
async function fileHash(file) {
  const buf = await file.arrayBuffer();
  return sha256Hex(buf);
}
async function ocrImage(q, onProgress) {
  const res = await Tesseract.recognize(q.file, "eng", {
    logger: (m) => { if (m.status === "recognizing text" && onProgress) onProgress(m.progress || 0); }
  });
  return res.data.text;
}
async function ocrPdf(q) {
  if (!window.pdfjsLib) throw new Error("PDF engine not loaded (needs internet on first run)");
  pdfjsLib.GlobalWorkerOptions.workerSrc = "https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/build/pdf.worker.min.js";
  const buf = await q.file.arrayBuffer();
  const pdf = await pdfjsLib.getDocument({ data: buf }).promise;
  const pages = Math.min(pdf.numPages, 3);
  let all = "";
  for (let p = 1; p <= pages; p++) {
    const page = await pdf.getPage(p);
    const viewport = page.getViewport({ scale: 2 });
    const canvas = document.createElement("canvas");
    canvas.width = viewport.width; canvas.height = viewport.height;
    await page.render({ canvasContext: canvas.getContext("2d"), viewport }).promise;
    const dataUrl = canvas.toDataURL("image/jpeg", 0.8);
    if (p === 1) q.preview = dataUrl;
    const res = await Tesseract.recognize(dataUrl, "eng");
    all += res.data.text + "\n";
    q.progress = Math.round((p / pages) * 100); render();
  }
  return all;
}

/* ============================== boot ============================== */
loadDb();

/* One-click demo: "#demo" in the URL (or the Try demo button) signs into a
   local demo account pre-loaded with sample invoices, so every screen has
   real data immediately. Demo invoices are normal records — fully editable. */
async function startDemo() {
  let user = APP.db.users.find((u) => u.email === "demo@invoicevision.app");
  if (!user) {
    const salt = uid();
    user = { id: uid(), name: "Demo Analyst", email: "demo@invoicevision.app", salt,
             pwHash: await hashPassword("demo12345", salt), createdAt: new Date().toISOString(),
             settings: { geminiKey: "", geminiModel: "gemini-2.0-flash" } };
    APP.db.users.push(user);
  }
  APP.user = user; saveSession(user.id);
  if (!APP.db.invoices.some((i) => i.userId === user.id)) {
    APP.db.invoices.push(...sampleSeed().map((r) => ({ ...r, id: uid(), userId: user.id })));
  }
  saveDb(); startApp();
  toast("Demo workspace", "14 sample invoices loaded — everything is editable.", "ok");
}

if (restoreSession()) {
  startApp();
} else if (location.hash === "#login") {
  byId("authScreen").classList.remove("hidden");
  renderAuth("login");
} else {
  /* First visit: open the demo workspace populated with real records so every
     screen has data. Logout reveals the login / register screen. */
  startDemo();
}
if (false) {
  byId("authScreen").classList.remove("hidden");
  renderAuth("login");
}
byId("logoutBtn").addEventListener("click", () => IV.logout());
byId("enginePill").textContent = window.Tesseract ? "◉ OCR ready" : "◉ local engine";


