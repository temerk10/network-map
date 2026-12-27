"use strict";

// Names and text in packets come from the network and can't be trusted, so
// everything goes into the page as text, never as HTML.

const $ = (id) => document.getElementById(id);
const KEY = location.hash.slice(1);
const GROUPS = {
  web: "Web",
  services: "Network services (DNS, DHCP, ping)",
  remote: "Remote login and file sharing",
  other: "Everything else",
};
const POLL = 700;        // Milliseconds between updates.
const MAX_ROWS = 1000;
const MAX_DOTS = 160;
const SVG = "http://www.w3.org/2000/svg";
const still = matchMedia("(prefers-reduced-motion: reduce)");

let state = null;        // The latest answer from the server.
let generation = null;   // Changes when a new capture begins.
let lastId = 0;
let chosen = null;       // {device, peer, label} picked on the map.
let findingId = null;    // The warning shown in the details.
let packetId = null;     // The packet shown in the details.
let filterVersion = 0;

// Helpers

function el(tag, options = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, options);
  node.append(...children);
  return node;
}

function svg(tag, attributes = {}, text = null) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== null) node.textContent = text;
  return node;
}

function size(bytes) {
  const units = ["bytes", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (bytes >= 1000 && unit < units.length - 1) { bytes /= 1000; unit += 1; }
  return `${unit && bytes < 100 ? bytes.toFixed(1) : Math.round(bytes)} ${units[unit]}`;
}

const count = (number, word) => `${number.toLocaleString()} ${word}${number === 1 ? "" : "s"}`;

function short(text, most) {
  return text.length > most ? text.slice(0, most - 1) + "…" : text;
}

// The end of a site's name says the most, so cut the start.
function shortLabel(data, most) {
  return data.kind === "remote" && data.names.length && data.label.length > most
    ? "…" + data.label.slice(1 - most) : short(data.label, most);
}

function showError(text) {
  $("error").textContent = text;
  $("error").hidden = !text;
}

async function call(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "X-Key": KEY } });
  if (response.ok) return response;
  let text = "Something went wrong.";
  try { text = (await response.json()).error; } catch (error) { /* Keep the general text. */ }
  throw new Error(text);
}

function filterQuery() {
  const query = new URLSearchParams({ filter: $("filter").value });
  if (chosen) {
    query.set("device", chosen.device);
    if (chosen.peer) query.set("peer", chosen.peer);
    else query.set("way", $("way").value);
  }
  return query;
}

// The map

const nodes = new Map();   // id -> {data, group, x, y, toX, toY}
const links = new Map();   // "a|b" -> {data, group, seen, hit, path, rate}
let dots = [];
let order = [];            // Keeps devices in the same order while they are on the map.

const layers = {};
for (const name of ["zones", "links", "dots", "devices"]) {
  layers[name] = svg("g");
  $("drawing").append(layers[name]);
}

const ICONS = {
  self: "M-9 -7h18v11h-18z M-4 8h8 M0 4v4",
  device: "M-7 -8h14v16h-14z M-3 4h6 M-3 -4h6 M-3 0h6",
  remote: "M-6 6a4.5 4.5 0 0 1 -.6 -8.9a6.2 6.2 0 0 1 11.9 -1a5 5 0 0 1 .7 9.9z",
  router: "M-11 0h22v7h-22z M-6 0v-7 M6 0v-7 M-6 3.5h.1 M-2 3.5h.1 M4 3.5h3",
  everyone: "M0 -2v0 M-4 2a5.6 5.6 0 0 1 0 -8 M4 2a5.6 5.6 0 0 0 0 -8 M-7.5 5a10.4 10.4 0 0 1 0 -14 M7.5 5a10.4 10.4 0 0 0 0 -14 M0 0v9",
};

function makeDevice(data) {
  const big = data.kind === "router" ? 23 : 17;
  const group = svg("g", { class: "device " + data.kind, tabindex: 0, role: "button" });
  group.append(svg("circle", { class: "back", r: big }),
               svg("path", { class: "icon", d: ICONS[data.kind] }));
  const label = svg("text");
  const note = svg("text", { class: "note" });
  group.append(label, note);
  const badge = svg("g", { class: "badge", transform: `translate(${big * 0.72} ${-big * 0.72})` });
  badge.append(svg("circle", { r: 8.5 }), svg("text", { y: 4, "text-anchor": "middle" }, "!"));
  group.append(badge);
  const node = { data, group, label, note, badge, big, x: null };
  const pick = () => choose({ device: node.data.id, label: node.data.label });
  group.addEventListener("click", pick);
  group.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); pick(); }
  });
  group.addEventListener("pointermove", (event) => tip(event, deviceTip(node.data)));
  group.addEventListener("pointerleave", hideTip);
  layers.devices.append(group);
  return node;
}

function updateDevice(node, data) {
  node.data = data;
  node.group.setAttribute("class", "device " + data.kind
    + (chosen && (chosen.device === data.id || chosen.peer === data.id) ? " chosen" : ""));
  node.group.setAttribute("aria-label", [data.label, data.note, data.warning && "has a warning"].filter(Boolean).join(", "));
  node.label.textContent = shortLabel(data, 28);
  node.badge.setAttribute("class", data.warning === 2 ? "badge high" : "badge");
  node.badge.setAttribute("visibility", data.warning ? "visible" : "hidden");
  node.note.textContent = short(data.note || "", 34);
}

function placeLabels(node) {
  const middle = node.data.kind === "router" || node.data.kind === "everyone";
  const side = node.data.kind === "remote" ? 1 : -1;
  for (const [text, line] of [[node.label, 0], [node.note, 1]]) {
    const y = middle ? node.big + 15 + line * 13 : (node.note.textContent ? -2 + line * 14 : 4);
    text.setAttribute("text-anchor", middle ? "middle" : side > 0 ? "start" : "end");
    text.setAttribute("x", middle ? 0 : side * (node.big + 8));
    text.setAttribute("y", y);
  }
}

function layout() {
  const width = $("drawing").clientWidth;
  const height = $("drawing").clientHeight;
  const top = 48, bottom = height - 44;
  const narrow = width < 700;
  const middle = width / 2, center = (top + bottom) / 2;
  const shown = order.map((id) => nodes.get(id)).filter((node) => node);
  const column = (kinds, side) => {
    const group = shown.filter((node) => kinds.includes(node.data.kind));
    const step = Math.min(64, (bottom - top) / Math.max(1, group.length));
    // Two uneven columns leave room for the labels when there are many devices.
    const reach = Math.min(width * (narrow ? 0.2 : 0.27), 420);
    group.forEach((node, index) => {
      const y = center + (index - (group.length - 1) / 2) * step;
      const bend = 1 - ((y - center) / ((bottom - top) / 2)) ** 2;
      node.toX = middle + side * (reach + bend * (narrow ? 0 : 70));
      node.toY = y;
      node.group.style.setProperty("--scale", Math.min(1, step / 38));
      node.scale = Math.min(1, step / 38);
    });
  };
  column(["self", "device"], -1);
  column(["remote"], 1);
  const routers = shown.filter((node) => node.data.kind === "router");
  routers.forEach((node, index) => {
    node.toX = middle;
    node.toY = center + (index - (routers.length - 1) / 2) * 100 - (height > 380 ? 20 : 45);
  });
  for (const node of shown.filter((n) => n.data.kind === "everyone")) {
    node.toX = middle;
    node.toY = bottom - 42;
  }
  for (const node of shown) {
    if (node.x === null) { node.x = node.toX; node.y = node.toY; }
    placeLabels(node);
  }
  layers.zones.replaceChildren();
  if (shown.length) {
    const reach = Math.min(width * 0.27, 420) + (narrow ? 0 : 35);
    layers.zones.append(
      svg("text", { class: "zone", x: middle - reach, y: 24, "text-anchor": "middle" }, "Your network"));
    if (shown.some((node) => node.data.kind === "remote")) {
      layers.zones.append(svg("text", { class: "zone", x: middle + reach, y: 24, "text-anchor": "middle" },
        narrow ? "Outside" : "Internet and other networks"));
    } else if (state && state.status.mode === "live") {
      const { title, internet } = state.status;
      const lines = title === "lo" ? ["This only shows traffic that", "stays inside this computer."]
        : internet && internet !== title ? [`Your internet traffic uses ${internet},`, `not ${title}. Stop, then pick ${internet}.`]
          : ["No internet traffic yet.", "Open a website to see it here."];
      lines.forEach((line, index) => layers.zones.append(svg("text", {
        class: "hint", x: middle + reach, y: center - 10 + index * 18, "text-anchor": "middle" }, line)));
    }
  }
}

function makeLink(key) {
  const group = svg("g", { class: "link" });
  const seen = svg("path");
  const hit = svg("path", { class: "hit" });
  group.append(seen, hit);
  const link = { key, group, seen, hit, bytes: null, packets: null, rate: 0 };
  group.addEventListener("click", () => choose({
    device: link.data.a, peer: link.data.b,
    label: `${labelOf(link.data.a)} and ${labelOf(link.data.b)}`,
  }));
  group.addEventListener("pointermove", (event) => tip(event, linkTip(link)));
  group.addEventListener("pointerleave", hideTip);
  layers.links.append(group);
  return link;
}

function updateLink(link, data, seconds, whole) {
  const total = data.bytes[0] + data.bytes[1];
  if (link.bytes !== null) {
    const rate = Math.max(0, total - link.bytes) / seconds;
    link.rate = link.rate * 0.6 + rate * 0.4;
    if (!whole && !still.matches) {
      [0, 1].forEach((way) => {
        const fresh = data.packets[way] - link.packets[way];
        for (let i = 0; i < Math.min(3, fresh) && dots.length < MAX_DOTS; i += 1) {
          addDot(link, data.group, way, Math.random() * POLL);
        }
      });
    }
  }
  link.bytes = total;
  link.packets = data.packets;
  link.data = data;
  const amount = whole ? total / 1000 : link.rate / 100;
  link.seen.setAttribute("class", "seen " + data.group);
  link.seen.style.strokeWidth = (1.5 + Math.min(5, Math.log10(1 + amount) * 1.6)).toFixed(1);
  link.seen.style.strokeOpacity = whole || link.rate > 1 ? 0.6 : 0.22;
  link.group.setAttribute("class", "link"
    + (chosen && chosen.device === data.a && chosen.peer === data.b ? " chosen" : ""));
}

// Each link is one or two curves: straight there, or by way of the router.
function linkCurves(link) {
  const a = nodes.get(link.data.a), b = nodes.get(link.data.b);
  const via = link.data.via && nodes.get(link.data.via);
  if (via) {
    return [[a.x, a.y, (a.x + via.x) / 2, a.y, via.x, via.y],
            [via.x, via.y, (via.x + b.x) / 2, b.y, b.x, b.y]];
  }
  const middle = $("drawing").clientWidth / 2;
  const sameSide = (a.x - middle) * (b.x - middle) > 0 && Math.abs(a.x - b.x) < 120;
  const pull = sameSide
    ? Math.sign(middle - a.x) * (30 + Math.min(110, Math.abs(a.y - b.y) * 0.45)) : 0;
  return [[a.x, a.y, (a.x + b.x) / 2 + pull, (a.y + b.y) / 2, b.x, b.y]];
}

function drawLink(link) {
  link.curves = linkCurves(link);
  const path = link.curves.map(([x1, y1, cx, cy, x2, y2]) =>
    `M${x1.toFixed(1)} ${y1.toFixed(1)}Q${cx.toFixed(1)} ${cy.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`).join("");
  if (path !== link.path) {
    link.path = path;
    link.seen.setAttribute("d", path);
    link.hit.setAttribute("d", path);
  }
}

function addDot(link, group, way, delay) {
  const circle = svg("circle", { class: "dot " + group, r: 4.5, visibility: "hidden" });
  layers.dots.append(circle);
  dots.push({ link, way, circle, start: performance.now() + delay, time: link.data.via ? 1300 : 900 });
}

function moveDots(now) {
  dots = dots.filter((dot) => {
    let part = (now - dot.start) / dot.time;
    if (part >= 1 || !links.has(dot.link.key)) { dot.circle.remove(); return false; }
    if (part < 0) return true;
    if (dot.way) part = 1 - part;
    const curves = dot.link.curves;
    const at = Math.min(curves.length - 1, Math.floor(part * curves.length));
    const t = part * curves.length - at, u = 1 - t;
    const [x1, y1, cx, cy, x2, y2] = curves[at];
    dot.circle.setAttribute("cx", u * u * x1 + 2 * u * t * cx + t * t * x2);
    dot.circle.setAttribute("cy", u * u * y1 + 2 * u * t * cy + t * t * y2);
    dot.circle.setAttribute("visibility", "visible");
    return true;
  });
}

let lastFrame = performance.now();
function frame(now) {
  const ease = still.matches ? 1 : 1 - Math.exp(-(now - lastFrame) / 150);
  lastFrame = now;
  for (const node of nodes.values()) {
    node.x += (node.toX - node.x) * ease;
    node.y += (node.toY - node.y) * ease;
    if (Math.abs(node.toX - node.x) + Math.abs(node.toY - node.y) < 0.2) {
      node.x = node.toX; node.y = node.toY;
    }
    const place = `translate(${node.x.toFixed(1)} ${node.y.toFixed(1)}) scale(${node.scale || 1})`;
    if (place !== node.place) { node.place = place; node.group.setAttribute("transform", place); }
  }
  for (const link of links.values()) drawLink(link);
  moveDots(now);
  requestAnimationFrame(frame);
}

function labelOf(id) {
  const node = nodes.get(id);
  return node ? node.data.label : id;
}

let lastMap = 0;
function updateMap(map, whole) {
  const seconds = Math.max(0.2, (performance.now() - lastMap) / 1000);
  lastMap = performance.now();
  const current = new Set(map.devices.map((device) => device.id));
  for (const [id, node] of nodes) if (!current.has(id)) { node.group.remove(); nodes.delete(id); }
  order = order.filter((id) => current.has(id));
  for (const data of map.devices) {
    if (!nodes.has(data.id)) nodes.set(data.id, makeDevice(data));
    if (nodes.get(data.id).data.kind !== data.kind) {  // For example, it turned out to be a router.
      nodes.get(data.id).group.remove();
      nodes.set(data.id, makeDevice(data));
    }
    if (!order.includes(data.id)) order.push(data.id);
    updateDevice(nodes.get(data.id), data);
  }
  const drawn = new Set();
  for (const data of map.links) {
    const key = data.a + "|" + data.b;
    drawn.add(key);
    if (!links.has(key)) links.set(key, makeLink(key));
    updateLink(links.get(key), data, seconds, whole);
  }
  for (const [key, link] of links) if (!drawn.has(key)) { link.group.remove(); links.delete(key); }
  layout();
  const more = [];
  if (map.hidden.local) more.push(count(map.hidden.local, "quieter device"));
  if (map.hidden.remote) more.push(count(map.hidden.remote, "quieter outside address").replace("addresss", "addresses"));
  $("hidden-count").textContent = more.length ? "Not drawn: " + more.join(", ") : "";
}

// Tooltips

function deviceTip(data) {
  return [data.label, data.note, data.vlans.length && `VLAN ${data.vlans.join(", ")}`, `Sent ${size(data.sent)}, received ${size(data.received)}`];
}

function linkTip(link) {
  const { a, b, bytes, protos } = link.data;
  return [`${labelOf(a)} and ${labelOf(b)}`, protos.map(([name]) => name).join(", "),
          `${size(bytes[0] + bytes[1])} in all` + (state.status.mode === "file" ? "" : `, ${size(link.rate)}/s now`)];
}

function tip(event, [title, ...lines]) {
  const box = $("tip");
  box.replaceChildren(el("b", { textContent: title }),
    ...lines.filter(Boolean).map((line) => el("div", { textContent: line })));
  box.hidden = false;
  const area = $("map").getBoundingClientRect();
  box.style.left = Math.min(event.clientX - area.left + 14, area.width - box.offsetWidth - 8) + "px";
  box.style.top = Math.min(event.clientY - area.top + 14, area.height - box.offsetHeight - 8) + "px";
}

function hideTip() { $("tip").hidden = true; }

// Choosing something on the map

function choose(what, finding = null) {
  findingId = finding;
  const same = finding === null && chosen && what && chosen.device === what.device && chosen.peer === what.peer;
  chosen = same ? null : what;
  packetId = null;
  $("way").value = finding === null ? "received" : "";  // A warning can be about both ways.
  $("chosen").hidden = !chosen;
  $("chosen").textContent = chosen ? `✕ ${chosen.label}` : "";
  showWay();
  if (state) updateMap(state.map, state.status.mode === "file");
  showChosen();
  refilter();
}

function showWay() {
  $("way-label").hidden = !chosen || Boolean(chosen.peer);
  $("table").classList.toggle("inspect", Boolean(chosen));
}

function facts(pairs) {
  const list = el("dl");
  for (const [name, value] of pairs) {
    if (value) list.append(el("dt", { textContent: name }), el("dd", { textContent: value }));
  }
  return list;
}

function showChosen() {
  if (packetId !== null) return;
  if (findingId !== null) { showFinding(); return; }
  const box = $("details");
  if (!chosen) {
    box.replaceChildren(el("p", { className: "muted",
      textContent: "Click a device to list every packet it received, with MAC addresses, VLAN and payload. Click a packet to read what it carries, or a line to see what two devices send each other." }));
    return;
  }
  const mine = [...links.values()].filter(({ data }) => (chosen.peer
    ? data.a === chosen.device && data.b === chosen.peer
    : data.a === chosen.device || data.b === chosen.device));
  if (chosen.peer) {
    if (!mine.length) return;
    const { a, b, bytes, packets, protos, via } = mine[0].data;
    box.replaceChildren(el("h2", { textContent: chosen.label }), facts([
      [`From ${labelOf(a)}`, `${size(bytes[0])} in ${count(packets[0], "packet")}`],
      [`From ${labelOf(b)}`, `${size(bytes[1])} in ${count(packets[1], "packet")}`],
      ["Goes through", via && labelOf(via)],
    ]), el("h3", { textContent: "Protocols" }), facts(protos.map(([name, bytesOf]) => [name, size(bytesOf)])));
    return;
  }
  const node = nodes.get(chosen.device);
  if (!node) return;
  const data = node.data;
  const extra = data.address_count - data.addresses.length;
  const warnings = state.map.findings.filter((f) => f.device === data.id || f.peer === data.id);
  const peers = mine.map(({ data: d }) => [labelOf(d.a === data.id ? d.b : d.a),
    `${size(d.bytes[0] + d.bytes[1])}, ${d.protos.slice(0, 3).map(([name]) => name).join(", ")}`]);
  box.replaceChildren(el("h2", { textContent: data.label }), facts([
    ["Addresses", data.addresses.join(", ") + (extra > 0 ? ` and ${extra} more` : "")],
    ["MAC", data.mac],
    ["VLAN", data.vlans.join(", ") || (["device", "self", "router"].includes(data.kind) && "None seen")],
    ["Name from", data.looked_up && "a DNS lookup of the address. It can be the hosting company instead of the site."],
    ["Also seen as", data.names.filter((name) => name !== data.label).join(", ")],
    ["Sent", size(data.sent)], ["Received", size(data.received)],
    ["Packets", data.packets.toLocaleString()],
  ]));
  if (warnings.length) {
    box.append(el("h3", { textContent: "Warnings" }),
      ...warnings.map((finding) => el("p", {}, levelMark(finding), " ", finding.title)));
  }
  if (peers.length) box.append(el("h3", { textContent: "Talks to" }), facts(peers));
}

// Warnings

const LEVELS = { high: "Serious", medium: "Worth a look" };

function levelMark(finding) {
  return el("span", { className: "level " + finding.level, textContent: LEVELS[finding.level] });
}

function listFindings(findings) {
  const serious = findings.filter((f) => f.level === "high").length;
  $("tab-findings").textContent = findings.length
    ? `Warnings (${findings.length}${serious ? `, ${serious} serious` : ""})` : "Warnings";
  const text = JSON.stringify([findings, findingId]);
  if (text === listFindings.last) return;  // Redrawing would take the keyboard focus away.
  listFindings.last = text;
  const focused = document.activeElement && document.activeElement.dataset.finding;
  if (!findings.length) {
    $("findings").replaceChildren(el("p", { className: "muted",
      textContent: "Nothing has stood out so far. That is a good sign, but it isn't proof that the network is safe." }));
    return;
  }
  $("findings").replaceChildren(...findings.map((finding) => {
    const row = el("button", { className: "finding" + (finding.id === findingId ? " chosen" : "") },
      levelMark(finding),
      el("span", {}, el("b", { textContent: finding.title }), finding.seen),
      el("span", { className: "muted", textContent: finding.kind === "attack" ? "Possible attack or risk" : "Bottleneck" }));
    row.dataset.finding = finding.id;
    row.addEventListener("click", () => choose(finding.device ? {
      device: finding.device, peer: finding.peer || undefined,
      label: labelOf(finding.device) + (finding.peer ? ` and ${labelOf(finding.peer)}` : ""),
    } : null, finding.id));
    return row;
  }));
  if (focused) {
    const row = $("findings").querySelector(`[data-finding="${focused}"]`);
    if (row) row.focus();
  }
}

function showFinding() {
  const finding = state.map.findings.find((f) => f.id === findingId);
  if (!finding) return;
  const text = JSON.stringify(finding);
  if ($("details").dataset.shown === text && $("details").querySelector(".level")) return;
  const show = el("button", { textContent: "Show the packets" });
  show.addEventListener("click", () => openTab("packets"));
  $("details").replaceChildren(el("h2", { textContent: finding.title }), levelMark(finding),
    el("h3", { textContent: "What was seen" }), el("p", { textContent: finding.seen }),
    el("p", { className: "muted", textContent: `From ${finding.first} s to ${finding.last} s.` }),
    el("h3", { textContent: "What to do" }), el("p", { textContent: finding.advice }), show);
  $("details").dataset.shown = text;
}

function openTab(name) {
  for (const [tab, panel] of [["packets", "packet-view"], ["findings", "findings"]]) {
    $("tab-" + tab).setAttribute("aria-selected", tab === name);
    $(panel).hidden = tab !== name;
  }
}
$("tab-packets").addEventListener("click", () => openTab("packets"));
$("tab-findings").addEventListener("click", () => openTab("findings"));

// The packet list

function makeRow(row) {
  const cell = (text, title = "", more = "", kind = "") => {
    const small = el("small", { textContent: more, className: kind });
    return el("td", { title }, text, ...(more ? [small] : []));
  };
  const number = (text) => el("td", { textContent: text, className: "number" });
  const line = el("tr", { tabIndex: -1 }, number(row.id), number(row.time.toFixed(3)),
    cell(row.src, row.src_address, row.src_mac, "mac"), cell(row.dst, row.dst_address, row.dst_mac, "mac"),
    number(row.vlan),
    el("td", {}, el("i", { className: row.group }), row.proto),
    number(row.length), cell(row.info, [row.info, row.payload].filter(Boolean).join("\n"), row.payload));
  line.dataset.id = row.id;
  if (row.id === packetId) line.className = "chosen";
  return line;
}

function addRows(rows, more, fresh) {
  const body = $("rows");
  if (fresh || more) {  // Too many to add one by one, so begin again with the newest.
    body.replaceChildren();
    $("earlier").hidden = !more;
  }
  body.append(...rows.map(makeRow));
  if ($("follow").checked) {
    while (body.rows.length > MAX_ROWS) { body.rows[0].remove(); $("earlier").hidden = false; }
    if (rows.length) $("scroll").scrollTop = $("scroll").scrollHeight;
  }
}

function showNone() {
  const { rows } = $("rows");
  $("none").hidden = rows.length > 0 || !state || !state.total;
  const way = chosen && !chosen.peer && !$("filter").value && $("way").value;
  $("none").textContent = way ? `${chosen.label} hasn't ${way} any packets yet. You can pick the other way above.`
    : "No packets match.";
}

function refilter() {
  filterVersion += 1;
  lastId = 0;
  update(true);
}

$("earlier").addEventListener("click", async () => {
  const first = $("rows").rows[0];
  if (!first) return;
  const version = filterVersion;
  const query = filterQuery();
  query.set("before", first.dataset.id);
  try {
    const answer = await (await call("api/earlier?" + query)).json();
    if (version !== filterVersion) return;
    $("follow").checked = false;
    const height = $("scroll").scrollHeight;
    $("rows").prepend(...answer.rows.map(makeRow));
    $("earlier").hidden = !answer.more;
    $("scroll").scrollTop += $("scroll").scrollHeight - height;
  } catch (error) { showError(error.message); }
});

async function showPacket(id) {
  packetId = id;
  for (const row of $("rows").rows) row.className = Number(row.dataset.id) === id ? "chosen" : "";
  let packet;
  try {
    packet = await (await call("api/packet?id=" + id)).json();
  } catch (error) {
    if (packetId === id) $("details").replaceChildren(el("p", { textContent: error.message }));
    return;
  }
  if (packetId !== id) return;
  const box = $("details");
  box.replaceChildren(el("h2", { textContent: `Packet ${packet.id}: ${packet.proto}` }),
    el("p", { textContent: packet.info }),
    facts([
      ["From", endpoint(packet.src, packet.src_address)], ["From MAC", packet.src_mac || "Not recorded"],
      ["To", endpoint(packet.dst, packet.dst_address)], ["To MAC", packet.dst_mac || "Not recorded"],
      ["VLAN", packet.vlan || "None (no tag)"],
      ["Time", new Date(packet.time * 1000).toLocaleString()], ["Size", `${packet.length} bytes`]]));
  // What it carries comes first, because that is what most people want to know.
  const isPayload = (layer) => layer.title === "Payload";
  for (const layer of packet.layers.filter(isPayload)) {
    box.append(el("h3", { textContent: "Payload" }), facts(layer.fields.filter(([name]) => name !== "Text")));
    for (const [name, text] of layer.fields) {
      if (name === "Text") box.append(el("pre", { className: "text", textContent: text, tabIndex: 0 }));
    }
  }
  for (const layer of packet.layers.filter((other) => !isPayload(other))) {
    box.append(el("h3", { textContent: layer.title }), facts(layer.fields));
  }
  box.append(el("h3", { textContent: "Raw bytes" }), el("pre", { textContent: hexDump(packet.hex) }));
  if (packet.stored * 2 > packet.hex.length) {
    box.append(el("p", { className: "muted", textContent: `The first ${packet.hex.length / 2} of ${packet.stored} bytes.` }));
  }
  box.scrollTop = 0;
}

function endpoint(name, address) {
  return name === address ? name : `${name} (${address})`;
}

function hexDump(hex) {
  const lines = [];
  for (let at = 0; at < hex.length; at += 16) {
    const bytes = hex.slice(at, at + 16).match(/../g);
    const text = bytes.map((byte) => {
      const code = parseInt(byte, 16);
      return code >= 32 && code < 127 ? String.fromCharCode(code) : ".";
    }).join("");
    lines.push(`${(at / 2).toString(16).padStart(4, "0")}  ${bytes.join(" ").padEnd(24)} ${text}`);
  }
  return lines.join("\n");
}

$("rows").addEventListener("click", (event) => {
  const row = event.target.closest("tr");
  if (!row) return;
  $("follow").checked = false;  // Keep the packet in view while it is being read.
  row.focus({ preventScroll: true });
  showPacket(Number(row.dataset.id));
});
$("rows").addEventListener("keydown", (event) => {
  const step = { ArrowDown: "nextElementSibling", ArrowUp: "previousElementSibling" }[event.key];
  const next = step && event.target.closest("tr")[step];
  if (!next) return;
  event.preventDefault();
  next.focus();
  showPacket(Number(next.dataset.id));
});

// Updates

function showStatus() {
  const { status, total, total_bytes: bytes, seconds } = state;
  const running = status.mode === "live" || status.mode === "sample";
  const what = {
    idle: "Not capturing.",
    live: `Capturing on ${status.title}.`,
    sample: "Showing an invented sample network, not yours.",
    file: `Showing ${status.title}.`,
    stopped: `Stopped. Last source: ${status.title}.`,
  }[status.mode];
  const length = seconds < 60 ? `${seconds.toFixed(seconds < 10 ? 1 : 0)} s` : `${Math.floor(seconds / 60)} min ${Math.floor(seconds % 60)} s`;
  const missed = status.dropped ? ` ${count(status.dropped, "packet")} missed because the network was too busy.` : "";
  $("status").textContent = what + (total ? ` ${count(total, "packet")}, ${size(bytes)} in ${length}.` : "") + missed;
  $("start").hidden = running;
  $("stop").hidden = !running;
  $("interface").disabled = running;
  $("save").disabled = !total;
  $("lookup").checked = state.lookup;
  $("empty").hidden = total > 0;
  if (status.mode === "live") $("empty-text").textContent = "Waiting for the first packet.";
}

let busy = false, again = false;
async function update(fresh = false) {
  if (busy) { again = again || fresh; return; }
  busy = true;
  const version = filterVersion;
  const query = filterQuery();
  query.set("generation", generation);
  query.set("after", lastId);
  try {
    const answer = await (await call("api/state?" + query)).json();
    if (version === filterVersion) {
      const restarted = answer.generation !== generation;
      if (restarted) {
        generation = answer.generation;
        for (const link of links.values()) link.group.remove();
        links.clear();
        order = [];
        packetId = null;
        chosen = null;
        findingId = null;
        $("chosen").hidden = true;
        showWay();
      }
      state = answer;
      addRows(answer.rows, answer.more, restarted || lastId === 0);
      lastId = answer.last_id;
      updateMap(answer.map, answer.status.mode === "file");
      showStatus();
      showNone();
      listFindings(answer.map.findings);
      showChosen();
      if (answer.status.error !== update.error) {
        update.error = answer.status.error;
        showError(answer.status.error);
      }
      update.lost = false;
    }
  } catch (error) {
    if (!update.lost) {
      showError(error instanceof TypeError
        ? "The connection to the network map was lost. Is it still running in the terminal?" : error.message);
    }
    update.lost = true;
    update.error = null;
  }
  busy = false;
  if (again) { again = false; update(); }
}

async function loadInterfaces() {
  const answer = await (await call("api/interfaces")).json();
  $("interface").replaceChildren(...answer.interfaces.map((card) => el("option", {
    value: card.name,
    textContent: card.name + (card.name === "lo" ? " (this computer only)"
      : !card.up ? " (not connected)" : card.addresses.length ? ` (${card.addresses[0]})` : ""),
  })));
  if (!answer.can_capture) {
    $("start").disabled = true;
    $("interface").disabled = true;
    $("start").title = "Admin rights weren't given. Run it again to capture.";
    $("empty-text").textContent = "Capturing is off, because admin rights weren't given. You can still open a saved capture or try the invented sample.";
  }
}

function action(id, work) {
  $(id).addEventListener("click", async () => {
    showError("");
    $(id).disabled = true;
    try { await work(); } catch (error) { showError(error.message); }
    $(id).disabled = false;
    update();
  });
}

action("start", () => {
  $("follow").checked = true;
  return call("api/start?" + new URLSearchParams({ interface: $("interface").value }), { method: "POST" });
});
action("stop", () => call("api/stop", { method: "POST" }));
action("sample", () => { $("follow").checked = true; return call("api/sample", { method: "POST" }); });
action("save", async () => {
  const data = await (await call("api/save")).blob();
  const link = el("a", { href: URL.createObjectURL(data),
    download: `capture-${new Date().toISOString().slice(0, 19).replace(/[T:]/g, "-")}.pcapng` });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
});
$("lookup").addEventListener("change", async () => {
  try {
    await call("api/lookup?on=" + Number($("lookup").checked), { method: "POST" });
  } catch (error) { showError(error.message); }
  update();
});
$("open").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async () => {
  const file = $("file").files[0];
  if (!file) return;
  showError("");
  $("status").textContent = `Reading ${file.name}.`;
  try {
    await call("api/open?" + new URLSearchParams({ name: file.name }), { method: "POST", body: file });
  } catch (error) { showError(error.message); }
  $("file").value = "";
  update();
});
$("chosen").addEventListener("click", () => choose(null));
let typing;
$("filter").addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(refilter, 200); });
$("way").addEventListener("change", refilter);
$("follow").addEventListener("change", () => { if ($("follow").checked) refilter(); });

for (const [group, name] of Object.entries(GROUPS)) {
  $("legend").append(el("li", {}, el("i", { className: group }), name));
}
new ResizeObserver(layout).observe($("drawing"));
requestAnimationFrame(frame);
loadInterfaces().catch((error) => showError(error.message));
update();
setInterval(update, POLL);
