// Eyes that look, a cat that ducks, and the dots of the app. No libraries, no requests.
"use strict";

const calm = matchMedia("(prefers-reduced-motion: reduce)");
document.documentElement.classList.add("js");

// ---- The cat, taken apart: the head is behind the box, the paws hang over its edge ----
const COLORS = { paper: "#ededef", ink: "#1b1b1e", card: "#c4833f", deep: "#8f5a26", night: "#121214" };
const HEAD = "M48 18.7C48 15.78 49.81 13.17 52.54 12.14C55.28 11.12 58.36 11.9 60.28 14.1L102 62H154L195.72 14.1C197.64 11.9 200.72 11.12 203.46 12.14C206.19 13.17 208 15.78 208 18.7V155C208 165.49 199.49 174 189 174C178.51 174 170 165.49 170 155V128H86V155C86 165.49 77.49 174 67 174C56.51 174 48 165.49 48 155ZM95 113C104.39 113 112 105.39 112 96C112 86.61 104.39 79 95 79C85.61 79 78 86.61 78 96C78 105.39 85.61 113 95 113ZM161 113C170.39 113 178 105.39 178 96C178 86.61 170.39 79 161 79C151.61 79 144 86.61 144 96C144 105.39 151.61 113 161 113Z";
const BOX = "M16 144H240V222C240 231.94 231.94 240 222 240H34C24.06 240 16 231.94 16 222Z";

function drawCat(place, index) {
  const { fur, box, ground, asleep } = place.dataset;
  const [f, b, g] = [COLORS[fur], COLORS[box], COLORS[ground]];
  const paws = '<rect x="48" y="110" width="38" height="64" rx="19"/><rect x="170" y="110" width="38" height="64" rx="19"/>';
  const lines = `<path d="M81 99Q95 109 109 99M147 99Q161 109 175 99" fill="none" stroke="${g}" stroke-width="6" stroke-linecap="round"/>`;
  const eyes = asleep === undefined
    ? `<g class="pupils" fill="${f}"><ellipse cx="95" cy="96" rx="5" ry="11.5"/><ellipse cx="161" cy="96" rx="5" ry="11.5"/></g><g class="lids" fill="${f}"><rect x="76" y="77" width="38" height="38"/><rect x="142" y="77" width="38" height="38"/></g>`
    : `<path fill="${f}" d="M74 75H182V117H74Z"/>${lines}`;
  place.innerHTML = `<svg viewBox="0 0 256 252" aria-hidden="true"><defs><clipPath id="up${index}"><rect x="-60" y="-300" width="376" height="444.2"/></clipPath><clipPath id="dn${index}"><rect y="144" width="256" height="90"/></clipPath><clipPath id="fu${index}"><rect y="140" width="256" height="90"/></clipPath></defs><g clip-path="url(#up${index})"><g class="head"><path fill="${f}" fill-rule="evenodd" d="${HEAD}"/>${eyes}</g></g><path fill="${b}" d="${BOX}"/><g clip-path="url(#dn${index})"><g class="paws" fill="${g}" stroke="${g}" stroke-width="22">${paws}</g></g><g clip-path="url(#fu${index})"><g class="paws" fill="${f}">${paws}</g></g></svg>`;
}

function drawEyes(place, white, black) {
  place.innerHTML = `<svg viewBox="-148 -52 296 104" aria-hidden="true"><circle cx="-90" r="50" fill="${white}"/><circle cx="90" r="50" fill="${white}"/><g class="pupils" fill="${black}"><ellipse cx="-90" rx="15" ry="34"/><ellipse cx="90" rx="15" ry="34"/></g><g class="lids" fill="${black}"><rect x="-144" y="-54" width="108" height="108"/><rect x="36" y="-54" width="108" height="108"/></g></svg>`;
}

document.querySelectorAll(".cat").forEach(drawCat);
document.querySelectorAll(".peep, .eyes").forEach((place) => drawEyes(place, COLORS.paper, COLORS.night));

// ---- Looking: every pair of pupils follows the pointer on its own spring ----
class Looker {
  constructor(place) {
    this.place = place;
    this.pupils = place.querySelector(".pupils");
    this.lids = place.querySelectorAll(".lids rect");
    const isCat = place.classList.contains("cat");
    this.reach = isCat ? [8, 5] : [26, 14];
    this.x = this.y = this.vx = this.vy = this.tx = this.ty = 0;
    this.visible = false;
    this.lids.forEach((lid) => { lid.style.transformBox = "fill-box"; lid.style.transformOrigin = "50% 0%"; lid.style.transform = "scaleY(0)"; });
  }
  aim(px, py) {
    const r = this.place.getBoundingClientRect();
    const dx = px - (r.left + r.width / 2), dy = py - (r.top + r.height * 0.4), far = Math.hypot(dx, dy) || 1, pull = Math.min(1, far / 260);
    this.tx = (dx / far) * this.reach[0] * pull;
    this.ty = (dy / far) * this.reach[1] * pull;
  }
  step(dt) {
    this.vx += (170 * (this.tx - this.x) - 21 * this.vx) * dt; this.vy += (170 * (this.ty - this.y) - 21 * this.vy) * dt;
    this.x += this.vx * dt; this.y += this.vy * dt;
    this.pupils.setAttribute("transform", `translate(${this.x.toFixed(2)} ${this.y.toFixed(2)})`);
    return Math.abs(this.tx - this.x) + Math.abs(this.ty - this.y) + Math.abs(this.vx) + Math.abs(this.vy) > 0.05;
  }
  blink() {
    if (!this.lids[0].animate) return;
    this.lids.forEach((lid) => lid.animate([{ transform: "scaleY(0)" }, { transform: "scaleY(1)", offset: 0.35 }, { transform: "scaleY(1)", offset: 0.5 }, { transform: "scaleY(0)" }], { duration: 230, easing: "ease-out" }));
  }
}

const lookers = [...document.querySelectorAll(".cat:not([data-asleep]), .peep, .eyes")].map((place) => new Looker(place));
let looping = false, last = 0;
function look(now) {
  const dt = Math.min(0.032, (now - last) / 1000 || 0.016);
  last = now;
  let busy = false;
  for (const looker of lookers) if (looker.visible) busy = looker.step(dt) || busy;
  looping = busy;
  if (busy) requestAnimationFrame(look);
}
function wake() { if (!looping && !calm.matches) { looping = true; last = performance.now(); requestAnimationFrame(look); } }

addEventListener("pointermove", (event) => {
  if (event.pointerType === "touch") return;
  for (const looker of lookers) if (looker.visible) looker.aim(event.clientX, event.clientY);
  wake();
}, { passive: true });

// Now and then they blink, and on phones, where nothing hovers, they look around
const idle = matchMedia("(hover: none)");
setInterval(() => {
  if (calm.matches || document.hidden) return;
  for (const looker of lookers) {
    if (!looker.visible) continue;
    if (Math.random() < 0.4) looker.blink();
    if (idle.matches) { looker.tx = (Math.random() * 2 - 1) * looker.reach[0]; looker.ty = (Math.random() * 2 - 1) * looker.reach[1]; wake(); }
  }
}, 2600);

// ---- The cat in the hero comes out, and ducks when touched ----
const hero = document.querySelector(".hero-cat");
const down = "translateY(175px)", tucked = "translateY(-46px)";
function comeOut(from) {
  if (calm.matches || !hero.animate) return;
  hero.querySelector(".head").animate([{ transform: from ? "none" : down }, ...(from ? [{ transform: down, offset: 0.24, easing: "linear" }, { transform: down, offset: 0.5 }] : []), { transform: "translateY(-9px)", offset: from ? 0.78 : 0.62, easing: "ease-in-out" }, { transform: "none" }], { duration: from ? 1150 : 700, easing: "cubic-bezier(0.3, 0, 0.2, 1)", fill: "backwards", delay: from ? 0 : 650 });
  hero.querySelectorAll(".paws").forEach((paws) => paws.animate([{ transform: from ? "none" : tucked }, ...(from ? [{ transform: tucked, offset: 0.12 }, { transform: tucked, offset: 0.76 }] : [{ transform: tucked, offset: 0.7 }]), { transform: "none" }], { duration: from ? 1150 : 900, easing: "ease-out", fill: "backwards", delay: from ? 0 : 650 }));
}
comeOut(false);
let busyUntil = 0;
hero.addEventListener("click", () => { if (performance.now() > busyUntil) { busyUntil = performance.now() + 1150; comeOut(true); } });

// ---- The dots, by the rules of the app (crates/hostscan-gui/src/field.rs) ----
const GROUPS = [
  [8, "#e8766c", 1, "Act now", "Attackers are known to use a flaw in these packages. In this demo, that includes sudo."],
  [50, "#efac13", 1, "High", "Likely to be attacked soon, or severe and reachable from other machines."],
  [164, "#e9ef9c", 0.94, "Planned", "At least medium severity, and a fix exists. The next normal update takes care of them."],
  [43, "#6ba6ef", 0.9, "Low", "No fix yet, or little impact. Good to know, nothing to lose sleep over."],
  [230, "#21784e", 0.86, "Nothing known", "Nobody has reported a flaw in these versions. That can change tomorrow."],
];
const TOTAL = GROUPS.reduce((sum, [count]) => sum + count, 0);
const field = document.getElementById("field"), readout = document.getElementById("readout"), keys = [...document.querySelectorAll("#key button")];
const pen = field.getContext("2d");
const AIR = 0.46, SPREAD = 2400, LONGEST = 0.34;
let columns = 1, pitch = 1, width = 0, chosen = -1, drawing = false, played = false;
const hops = GROUPS.map(() => null), dim = GROUPS.map(() => 0);
let born = Infinity;

/** Up and down as gravity has it, then once more, much lower. */
const hop = (t) => { const arc = (u) => 4 * u * (1 - u); return t <= 0 || t >= 1 ? 0 : t < 0.64 ? arc(t / 0.64) : 0.16 * arc((t - 0.64) / 0.36); };
const backOut = (t) => { const p = Math.min(1, Math.max(0, t)) - 1; return p * p * (2.70158 * p + 1.70158) + 1; };

function measure() {
  const box = field.getBoundingClientRect(), scale = Math.min(3, devicePixelRatio || 1);
  width = box.width;
  field.width = Math.round(box.width * scale); field.height = Math.round(box.height * scale);
  pen.setTransform(scale, 0, 0, scale, 0, 0);
  pitch = Math.min(34, Math.floor(Math.sqrt((box.width * (box.height - 12)) / TOTAL)));
  while (pitch > 4 && Math.ceil(TOTAL / Math.floor(box.width / pitch)) * pitch > box.height - 12) pitch--;
  columns = Math.floor(box.width / pitch);
  redraw();
}

function draw(now) {
  const t = now / 1000, still = calm.matches;
  let busy = t - born < 1.4 && !still;
  pen.clearRect(0, 0, field.width, field.height);
  const front = [];
  let n = 0;
  GROUPS.forEach(([count, color, size], g) => {
    const want = chosen >= 0 && chosen !== g ? 1 : 0;
    dim[g] += (want - dim[g]) * (still ? 1 : 0.18);
    if (Math.abs(want - dim[g]) > 0.01) busy = true; else dim[g] = want;
    const jump = hops[g];
    if (jump && t - jump.t > AIR + LONGEST) hops[g] = null; else if (jump) busy = true;
    pen.fillStyle = color; pen.globalAlpha = 1 - 0.72 * dim[g];
    pen.beginPath();
    for (let i = 0; i < count; i++, n++) {
      const x = ((n % columns) + 0.5) * pitch, y = 12 + (Math.floor(n / columns) + 0.5) * pitch;
      let r = pitch * 0.38 * size;
      if (!still) r *= t < born ? 0 : backOut((t - born - (Math.hypot(x, y) / width) * 0.75) / 0.55);
      const up = hops[g] ? Math.min(11, pitch * 0.62) * hop((t - hops[g].t - Math.min(LONGEST, Math.hypot(x - hops[g].x, y - hops[g].y) / SPREAD)) / AIR) : 0;
      if (r <= 0) continue;
      if (up) front.push([x, y - up, r, color, pen.globalAlpha]); else { pen.moveTo(x + r, y); pen.arc(x, y, r, 0, 7); }
    }
    pen.fill();
  });
  pen.globalAlpha = 1;
  for (const [x, y, r, color, alpha] of front) { pen.fillStyle = color; pen.globalAlpha = alpha; pen.beginPath(); pen.arc(x, y, r, 0, 7); pen.fill(); }
  pen.globalAlpha = 1;
  drawing = busy;
  if (busy) requestAnimationFrame(draw);
}
function redraw() { if (!drawing) { drawing = true; requestAnimationFrame(draw); } }

function choose(group, x, y, speak = true) {
  if (group === chosen) return;
  chosen = group;
  keys.forEach((key, g) => key.setAttribute("aria-pressed", String(g === group)));
  if (group >= 0) {
    if (!calm.matches && !hops[group]) hops[group] = { t: performance.now() / 1000, x, y };
    if (speak) readout.innerHTML = `<strong>${GROUPS[group][3]}</strong> ${GROUPS[group][4]}`;
  }
  redraw();
}
function groupAt(x, y) {
  const column = Math.floor(x / pitch), row = Math.floor((y - 12) / pitch);
  if (column < 0 || column >= columns || row < 0) return -1;
  let index = row * columns + column;
  if (index >= TOTAL) return -1;
  return GROUPS.findIndex(([count]) => (index -= count) < 0);
}
let ownRound = [];
const stopRound = () => { ownRound.forEach(clearTimeout); ownRound = []; };
const point = (event) => { stopRound(); const r = field.getBoundingClientRect(), x = event.clientX - r.left, y = event.clientY - r.top; choose(groupAt(x, y), x, y); };
field.addEventListener("pointermove", point);
field.addEventListener("pointerdown", point);
field.addEventListener("pointerleave", (event) => { if (event.pointerType !== "touch") choose(-1, 0, 0); });
keys.forEach((key, g) => {
  const pick = () => { stopRound(); choose(g, key.offsetLeft + 10, field.clientHeight); };
  key.addEventListener("pointerenter", (event) => { if (event.pointerType !== "touch") pick(); });
  key.addEventListener("focus", pick);
  key.addEventListener("click", pick);
});
document.getElementById("key").addEventListener("pointerleave", () => choose(-1, 0, 0));
new ResizeObserver(measure).observe(field);

// One round by themselves, so that everybody sees what they can do. Then it is the reader's turn.
function playRound() {
  if (played) return;
  played = true;
  born = performance.now() / 1000;
  redraw();
  if (calm.matches) return;
  GROUPS.forEach((_, g) => ownRound.push(setTimeout(() => choose(g, width * [0.1, 0.5, 0.35, 0.7, 0.5][g], 60 + g * 70, false), 1700 + g * 620)));
  ownRound.push(setTimeout(() => choose(-1, 0, 0), 1700 + 5 * 620 + 300));
}

// ---- What is on the screen ----
const seen = new IntersectionObserver((entries) => entries.forEach((entry) => {
  const looker = lookers.find((l) => l.place === entry.target);
  if (looker) { looker.visible = entry.isIntersecting; return; }
  if (!entry.isIntersecting) return;
  if (entry.target === field) playRound(); else entry.target.classList.add("seen");
  seen.unobserve(entry.target);
}), { threshold: 0.12 });
lookers.forEach((looker) => seen.observe(looker.place));
seen.observe(field);
document.querySelectorAll(".owns li, .box-outer, .box-net, .shell, .film video, .label, .systems, details").forEach((part) => { part.classList.add("in"); seen.observe(part); });

// ---- Menu on small screens ----
const menu = document.querySelector(".menu"), nav = document.getElementById("nav");
const open = (is) => { nav.classList.toggle("open", is); menu.setAttribute("aria-expanded", String(is)); menu.textContent = is ? "Close" : "Menu"; };
menu.addEventListener("click", () => open(!nav.classList.contains("open")));
nav.addEventListener("click", (event) => { if (event.target.closest("a")) open(false); });
addEventListener("keydown", (event) => { if (event.key === "Escape" && nav.classList.contains("open")) { open(false); menu.focus(); } });

// ---- Copy ----
document.querySelectorAll(".copy").forEach((button) => button.addEventListener("click", async () => {
  const code = document.querySelector(button.dataset.copy);
  try { await navigator.clipboard.writeText(code.textContent); button.textContent = "Copied"; }
  catch { getSelection().selectAllChildren(code); button.textContent = "Selected"; }
  setTimeout(() => (button.textContent = "Copy"), 1800);
}));
