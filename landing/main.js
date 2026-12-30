(() => {
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;


/* Horizon */
if (!calm) {
  const canvas = $(".hero canvas");
  if (mountHorizon(canvas)) requestAnimationFrame(() => canvas.classList.add("on"));
}

/* Navigation */
const nav = $("#nav"), burger = $(".burger"), menu = $("#menu");
const setMenu = (open) => {
  nav.classList.toggle("open", open);
  burger.setAttribute("aria-expanded", open);
  burger.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  document.body.style.overflow = open ? "hidden" : "";
};
burger.addEventListener("click", () => setMenu(!nav.classList.contains("open")));
menu.addEventListener("click", (e) => e.target.closest("a") && setMenu(false));
addEventListener("keydown", (e) => {
  if (e.key === "Escape" && nav.classList.contains("open")) { setMenu(false); burger.focus(); }
});
nav.addEventListener("focusout", (e) => {
  if (e.relatedTarget && !nav.contains(e.relatedTarget)) setMenu(false);
});
matchMedia("(min-width: 1021px)").addEventListener("change", () => setMenu(false));

/* One scroll pass: nav state, active link and the step line */
const links = $$("#menu a:not(.btn)");
const targets = links.map((a) => $(a.hash));
const steps = $("#steps"), items = $$("li", steps);
let queued = false;
const onScroll = () => {
  queued = false;
  nav.classList.toggle("stuck", scrollY > 24);
  let current = 0;
  targets.forEach((s, i) => { if (s.getBoundingClientRect().top < innerHeight * 0.4) current = i; });
  links.forEach((a, i) => (i === current ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current")));
  if (!calm) {
    const box = steps.getBoundingClientRect();
    const fill = Math.min(1, Math.max(0, (innerHeight * 0.82 - box.top) / (innerHeight * 0.4 + box.height * 0.3)));
    steps.style.setProperty("--fill", fill);
    items.forEach((li, i) => li.classList.toggle("lit", fill >= i / 3 - 0.01 && fill > 0));
  }
};
const queue = () => { if (!queued) { queued = true; requestAnimationFrame(onScroll); } };
addEventListener("scroll", queue, { passive: true });
addEventListener("resize", queue);
if (calm) items.forEach((li) => li.classList.add("lit"));
onScroll();

/* Reveals */
const reveal = new IntersectionObserver((entries) => {
  entries.filter((e) => e.isIntersecting).forEach((e, i) => {
    e.target.style.setProperty("--d", `${i * 0.07}s`);
    e.target.classList.add("in");
    reveal.unobserve(e.target);
  });
}, { rootMargin: "0px 0px -8% 0px" });
$$("[data-reveal]").forEach((el) => reveal.observe(el));

/* Scan results: SupplyGuard's scan of OWASP NodeGoat, 26 December 2026 */
const CONTRIBUTORS = [
  ["tar@4.4.8", "31 advisories, critical", 52],
  ["fsevents@1.2.9", "2 advisories, malicious", 42.5],
  ["tar@2.2.1", "29 advisories, critical, dev only", 14.7],
  ["brace-expansion@1.1.11", "8 advisories, high", 13.75],
  ["handlebars@4.0.5", "20 advisories, critical, dev only", 12],
  ["set-value@0.4.3", "2 advisories, critical", 11.5],
];
const LEVELS = ["critical", "high", "medium", "low"];
const NOW = { title: "Now", score: 100, total: 366, packages: 133, counts: [40, 211, 97, 18] };
const AFTER = { title: "After the change, predicted", score: 95, total: 142, packages: 54, counts: [12, 70, 49, 11] };

$("#contrib").innerHTML = CONTRIBUTORS.map(([name, why, points]) =>
  `<li><code>${name}</code><span>${why}</span><b>${points}</b><i style="width:${(points / 52) * 100}%"></i></li>`).join("");
const bars = (counts, max) => counts.map((n, i) =>
  `<div class="sv s-${LEVELS[i]}"><span>${LEVELS[i]}</span><i><u style="width:${(n / max) * 100}%"></u></i><b>${n}</b></div>`).join("");
$("#sev").innerHTML = bars(NOW.counts, 211);
$("#ba").innerHTML = [NOW, AFTER].map((s) =>
  `<section class="pane"><h3>${s.title}</h3><p class="score">${s.score} <small>of 100 risk</small></p><p>${s.total} findings in ${s.packages} packages</p>${bars(s.counts, 211)}</section>`).join("");

/* Attack graph: a selection of real paths from the same scan.
   [id, name, version, column, row, parents, severity, advisories, paths] */
const NODES = [
  ["root", "NodeGoat", "your project", 0, 2, [], "", 0, 0],
  ["nodemon", "nodemon", "1.19.1", 1, 0, ["root"], "", 0, 1],
  ["forever", "forever", "2.0.0", 1, 1, ["root"], "", 0, 1],
  ["express", "express", "4.16.4", 1, 3, ["root"], "medium", 2, 1],
  ["mongodb", "mongodb", "2.2.36", 1, 4, ["root"], "high", 1, 1],
  ["chok6", "chokidar", "2.1.6", 2, 0, ["nodemon"], "", 0, 1],
  ["monitor", "forever-monitor", "2.0.0", 2, 1, ["forever"], "", 0, 1],
  ["optimist", "optimist", "0.6.1", 2, 2, ["forever"], "", 0, 2],
  ["proxy", "proxy-addr", "2.0.4", 2, 3, ["express"], "critical", 1, 1],
  ["mcore", "mongodb-core", "2.1.20", 2, 4, ["mongodb"], "", 0, 1],
  ["chok8", "chokidar", "2.1.8", 3, 1, ["monitor"], "", 0, 1],
  ["minimist", "minimist", "0.0.10", 3, 2, ["optimist"], "critical", 2, 5],
  ["bson", "bson", "1.0.9", 3, 4, ["mcore"], "critical", 2, 1],
  ["fsevents", "fsevents", "1.2.9", 4, 0.5, ["chok6", "chok8"], "malicious", 2, 2],
  ["gyp", "node-pre-gyp", "0.12.0", 5, 0.5, ["fsevents"], "", 0, 2],
  ["tar", "tar", "4.4.8", 6, 0.5, ["gyp"], "critical", 31, 2],
].map(([id, name, version, col, row, parents, severity, advisories, paths]) =>
  ({ id, name, version, x: 1 + col * 167, y: 8 + row * 93, parents, severity, advisories, paths }));
const NODE_W = 136, NODE_H = 52, byId = Object.fromEntries(NODES.map((n) => [n.id, n]));
const graph = $("#graph");
const advisoryText = (n) => (n.advisories === 1 ? "1 advisory" : `${n.advisories} advisories`);

$("svg", graph).innerHTML = NODES.flatMap((n) => n.parents.map((p) => {
  const from = byId[p], x1 = from.x + NODE_W, y1 = from.y + NODE_H / 2, x2 = n.x, y2 = n.y + NODE_H / 2;
  const bend = Math.min(90, (x2 - x1) / 1.8);
  /* long edges stay level past the skipped column, then bend */
  const start = x2 - x1 > 100 ? x2 - 60 : x1;
  const d = start > x1 ? `M${x1} ${y1}H${start}C${start + 30} ${y1} ${x2 - 30} ${y2} ${x2} ${y2}` : `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`;
  return `<path class="edge" data-from="${p}" data-to="${n.id}" d="${d}"/>`;
})).join("") + NODES.map((n) => `<g class="node-g ${n.severity ? "v-" + n.severity : ""} ${n.id === "root" ? "is-root" : ""}" data-id="${n.id}" transform="translate(${n.x} ${n.y})"
    ${n.id === "root" ? "" : `role="button" tabindex="0" aria-label="${n.name} ${n.version}${n.severity ? ", " + n.severity : ""}"`}>
    <rect width="${NODE_W}" height="${NODE_H}" rx="13"/><text x="14" y="22">${n.name}</text><text class="sub" x="14" y="40">${n.version}</text>
    ${n.severity ? `<circle cx="${NODE_W - 16}" cy="${NODE_H / 2}" r="5"/>` : ""}</g>`).join("");

function selectNode(id) {
  const lit = new Set();
  (function up(n) { if (!lit.has(n)) { lit.add(n); byId[n].parents.forEach(up); } })(id);
  $$(".node-g", graph).forEach((g) => {
    g.classList.toggle("lit", lit.has(g.dataset.id));
    g.classList.toggle("picked", g.dataset.id === id);
    if (g.hasAttribute("role")) g.setAttribute("aria-pressed", g.dataset.id === id);
  });
  $$(".edge", graph).forEach((e) => e.classList.toggle("lit", lit.has(e.dataset.from) && lit.has(e.dataset.to)));
  const n = byId[id];
  $("#g-info").innerHTML = `<p class="g-name">${n.name}<span>${n.version}</span></p>
    <p>${n.severity ? `<span class="tag t-${n.severity}">${n.severity}</span>${advisoryText(n)}` : "No known advisory of its own"}</p>
    <p>${n.paths === 1 ? "One path leads here." : `${n.paths} paths lead here${n.id === "minimist" || n.id === "optimist" ? "; one is shown" : ""}.`}</p>`;
}
const pickFrom = (e) => { const g = e.target.closest(".node-g[role]"); if (g) selectNode(g.dataset.id); return g; };
graph.addEventListener("click", pickFrom);
graph.addEventListener("pointerover", (e) => e.pointerType === "mouse" && pickFrom(e));
graph.addEventListener("focusin", pickFrom);
graph.addEventListener("keydown", (e) => { if ((e.key === "Enter" || e.key === " ") && pickFrom(e)) e.preventDefault(); });
selectNode("fsevents");

/* The same data as an indented tree for narrow screens */
const branch = (id, seen) => NODES.filter((n) => n.parents.includes(id)).map((n) => {
  const again = seen.has(n.id); seen.add(n.id);
  return `<li><div class="${n.severity ? "v-" + n.severity : ""}"><b>${n.name}</b><span>${n.version}</span>${n.severity ? `<em>${n.severity}</em>` : ""}</div>${
    again ? "" : `<ul>${branch(n.id, seen)}</ul>`}</li>`;
}).join("");
$("#tree").innerHTML = `<li><div><b>NodeGoat</b><span>your project</span></div><ul>${branch("root", new Set())}</ul></li>`;

/* Copy the install commands */
const copy = $("#copy");
copy.addEventListener("click", async () => {
  const text = $("#cmd").innerText.trim();
  try {
    await navigator.clipboard.writeText(text);
    copy.textContent = "Copied";
  } catch {
    getSelection().selectAllChildren($("#cmd"));
    copy.textContent = "Press Ctrl+C";
  }
  setTimeout(() => (copy.textContent = "Copy"), 2400);
});

/* Dashboard views */
const tabs = $$("[role=tab]");
const show = (tab) => tabs.forEach((t) => {
  const on = t === tab;
  t.setAttribute("aria-selected", on);
  t.tabIndex = on ? 0 : -1;
  $("#" + t.getAttribute("aria-controls")).hidden = !on;
});
tabs.forEach((t, i) => {
  t.addEventListener("click", () => show(t));
  t.addEventListener("keydown", (e) => {
    const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!move) return;
    e.preventDefault();
    const next = tabs[(i + move + tabs.length) % tabs.length];
    show(next); next.focus();
  });
});
})();
