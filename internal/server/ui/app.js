"use strict";
// Admin UI for netcrawl-server. Uses the admin API with the session
// cookie; no external dependencies, all data is inserted via textContent.

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));
// Theme: dark by default; the choice is remembered in this browser.
function applyTheme(theme) {
  if (theme === "light") document.documentElement.dataset.theme = "light";
  else delete document.documentElement.dataset.theme;
  const sw = document.getElementById("theme-switch");
  if (sw) sw.setAttribute("aria-pressed", String(theme === "light"));
}
try { applyTheme(localStorage.getItem("netcrawl-theme")); } catch { /* storage blocked: stay dark */ }

let networks = [];
let currentTab = "overview";

const pages = {
  overview: ["Übersicht", "Auf einen Blick: Was hat sich in Ihrem Netz verändert?"],
  events: ["Ereignisse", "Änderungen im Netz, neueste zuerst."],
  hosts: ["Inventar", "Alle gefundenen Hosts. Zeile anklicken für Verlauf, Ports und Ereignisse des Geräts."],
  services: ["Dienste", "Welche Software in welcher Version auf welchen Geräten läuft."],
  networks: ["Netze & Crawler", "Welche Netze wie oft geprüft werden und welche Crawler das übernehmen."],
  settings: ["Benachrichtigungen", "Änderungen per Discord melden."],
  admin: ["Administration", "Export für KI-Agenten, einzelne Jobs, Job-Verlauf und Audit-Log."],
  device: ["Gerät", ""],
};
let installer = false;

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  let data = null;
  const text = await resp.text();
  if (text) { try { data = JSON.parse(text); } catch { data = { error: text }; } }
  if (!resp.ok) {
    const err = new Error((data && data.error) || resp.statusText);
    err.status = resp.status;
    throw err;
  }
  return data;
}

function fmt(ts) {
  if (!ts) return "–";
  return new Date(ts).toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" });
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function cell(tr, text, cls) {
  const td = el("td", text, cls);
  tr.appendChild(td);
  return td;
}

function emptyRow(tbody, cols, text) {
  const tr = document.createElement("tr");
  const td = cell(tr, text, "hint");
  td.colSpan = cols;
  tbody.appendChild(tr);
}

function list(v) {
  return String(v || "").split(",").map((t) => t.trim()).filter(Boolean);
}

function networkName(id) {
  const n = networks.find((x) => x.id === id);
  return n ? n.name : "#" + id;
}

function message(target, text, isError) {
  const m = typeof target === "string" ? $(target) : target;
  m.className = isError ? "error" : "ok";
  m.textContent = text;
  m.hidden = false;
}

// ---- login ----

function showLogin() {
  $("#login-view").hidden = false;
  $("#app-view").hidden = true;
  $("#sidebar").hidden = true;
  document.body.classList.remove("signed-in");
}

let serverVersion = "";

function showVersion(v) {
  serverVersion = v || "";
  $("#version").textContent = v ? "Version " + v : "";
}

// updateState says where an outdated crawler stands: "" (current or
// unknown), "running" (updates itself, within the first hour), "stuck"
// (still old after an hour), "manual" (no updater: reinstall) or
// "offline" (updates once it is back).
const UPDATE_STUCK_MS = 3600 * 1000;
function updateState(c) {
  if (!c.enabled || !c.outdated) return "";
  if (!c.self_update) return "manual";
  if (!crawlerOnline(c)) return "offline";
  const since = c.outdated_since ? Date.now() - new Date(c.outdated_since).getTime() : 0;
  return since >= UPDATE_STUCK_MS ? "stuck" : "running";
}

const updateLabel = { running: "wird aktualisiert", stuck: "Update hängt", manual: "neu installieren", offline: "veraltet" };

// crawlerVersion shows what a crawler runs and, if outdated, its update state.
function crawlerVersion(c) {
  if (!c.agent_version) return el("span", "–", "muted");
  const state = updateState(c);
  if (!c.outdated) return el("span", c.agent_version, "mono");
  const span = el("span", undefined, "nowrap");
  span.append(el("span", c.agent_version + " ", "mono"),
    el("span", updateLabel[state] || "veraltet", "pill " + (state === "running" ? "status-delivered" : state === "offline" || !state ? "status-pending" : "status-expired")));
  span.title = `Der Server hat Version ${c.server_version || serverVersion}. Anleitung oben über der Tabelle.`;
  return span;
}

// updateSentence describes one outdated crawler in a sentence.
function updateSentence(c) {
  const v = c.server_version || serverVersion;
  switch (updateState(c)) {
    case "running": return `Crawler „${c.id}“ läuft noch mit ${c.agent_version} und aktualisiert sich gerade selbst auf ${v} – meist in wenigen Minuten, nichts zu tun.`;
    case "stuck": return `Crawler „${c.id}“ läuft seit über einer Stunde noch mit ${c.agent_version}, der Server hat ${v}: Das automatische Update hat nicht geklappt.`;
    case "manual": return `Crawler „${c.id}“ läuft mit ${c.agent_version} und hat noch keinen automatischen Updater (installiert vor 0.11) – einmal neu installieren, dann bleibt er künftig von selbst aktuell.`;
    case "offline": return `Crawler „${c.id}“ läuft mit ${c.agent_version} und ist offline; sobald er wieder online ist, aktualisiert er sich selbst auf ${v}.`;
  }
  return "";
}

// renderUpdateHints fills the overview banner and the instructions above
// the crawler table.
function renderUpdateHints(crawlers) {
  const outdated = crawlers.filter((c) => updateState(c));
  // Overview: only what needs attention or is happening right now.
  const ov = $("#ov-update");
  ov.replaceChildren();
  const shown = outdated.filter((c) => updateState(c) !== "offline");
  ov.hidden = !shown.length;
  if (shown.length) {
    const act = shown.some((c) => ["stuck", "manual"].includes(updateState(c)));
    ov.className = "notice update-note" + (act ? "" : " info");
    const p = el("p");
    shown.forEach((c, i) => { if (i) p.appendChild(document.createElement("br")); p.append(updateSentence(c)); });
    ov.appendChild(p);
    if (act) {
      const b = el("button", "Anleitung anzeigen", "ghost small");
      b.type = "button";
      b.addEventListener("click", () => selectTab("networks"));
      ov.appendChild(b);
    }
  }

  // Networks & crawlers: what to do, per crawler.
  const box = $("#crawler-update");
  box.replaceChildren();
  box.hidden = !outdated.length;
  if (!outdated.length) return;
  const act = outdated.some((c) => ["stuck", "manual"].includes(updateState(c)));
  box.className = "notice" + (act ? "" : " info");
  for (const c of outdated) {
    const state = updateState(c);
    box.appendChild(el("p", updateSentence(c), "strong"));
    if (state !== "stuck" && state !== "manual") continue;
    const ol = el("ol", undefined, "update-steps");
    const step = (text, cmd) => {
      const li = el("li", text);
      if (cmd) li.appendChild(el("pre", cmd));
      ol.appendChild(li);
    };
    if (state === "manual") {
      step(`Unten bei „${c.id}“ auf „Installationsbefehl“ klicken und den Befehl auf dem Crawler-Rechner ausführen. Er installiert die aktuelle Version samt Updater (die Freigabe bleibt gleich).`);
      step("Docker-Crawler stattdessen im Verzeichnis des Crawlers neu bauen:", "docker compose up -d --build");
    } else {
      step("Auf dem Crawler-Rechner das Update von Hand anstoßen und das Ergebnis ansehen:",
        "sudo systemctl start netcrawl-agent-update\njournalctl -u netcrawl-agent-update -n 30 --no-pager");
      step("Steht dort „auto_update is off“: in /etc/netcrawl-agent/agent.json \"auto_update\": false entfernen oder auf true setzen, dann den Befehl oben wiederholen.");
      step("Läuft der Crawler in Docker, aktualisiert er sich nicht selbst – im Verzeichnis des Crawlers:", "docker compose up -d --build");
      step(`Klappt nichts davon: mit „Installationsbefehl“ neu installieren. Nach dem Update meldet NetCrawl „Crawler ${c.id} ist jetzt auf Version …“.`);
    }
    box.appendChild(ol);
  }
}

async function showApp(username) {
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  $("#sidebar").hidden = false;
  document.body.classList.add("signed-in");
  $("#who").textContent = username;
  loadNetworkOptions().catch(() => { /* retried when the dialog opens */ });
  if (!routeFromHash()) await refresh();
}

window.addEventListener("hashchange", () => {
  if ($("#app-view").hidden) return;
  if (!routeFromHash() && currentTab === "device") selectTab("hosts");
});

function selectTab(tab) {
  if (tab === "settings" && currentTab !== "settings") renderNotify(true);
  currentTab = tab;
  // Leaving the device page: drop its address.
  if (tab !== "device" && location.hash.startsWith("#/geraet/")) history.pushState(null, "", location.pathname + location.search);
  const nav = tab === "device" ? "hosts" : tab; // the device page belongs to the inventory
  for (const b of $$(".tab")) {
    b.classList.toggle("active", b.dataset.tab === nav);
    if (b.dataset.tab === nav) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  for (const p of $$(".panel")) p.hidden = p.dataset.panel !== tab;
  $("#page-title").textContent = pages[tab][0];
  $("#page-sub").textContent = pages[tab][1];
  refresh();
}

// ---- data ----

async function refresh() {
  try {
    networks = await api("GET", "/api/v1/admin/networks");
    fillNetworkSelects();
    const crawlers = await api("GET", "/api/v1/admin/crawlers");
    fillCrawlerSelects(crawlers);
    await updateBadge();
    renderLastDiscovery();
    switch (currentTab) {
      case "overview": renderUpdateHints(crawlers); return renderOverview(crawlers);
      case "events": return renderEvents();
      case "hosts": return renderHosts();
      case "services": return renderServices();
      case "networks": renderCrawlers(crawlers); renderUpdateHints(crawlers); await renderNetworks(); return renderPublicURL();
      case "admin": await renderExportTokens(); await renderCategoryRules(); await renderJobs(); return renderAudit();
      case "settings": return renderNotify(false);
      case "device": return renderDevice();
    }
  } catch (e) {
    if (e.status === 401) showLogin();
  }
}

function fillNetworkSelects() {
  for (const sel of [$("#ev-network"), $("#host-network"), $("#svc-network")]) {
    const cur = sel.value;
    sel.replaceChildren(new Option("Alle Netze", "0"));
    for (const n of networks) sel.appendChild(new Option(n.name, String(n.id)));
    sel.value = cur || "0";
    if (sel.selectedIndex < 0) sel.value = "0";
  }
}

function fillCrawlerSelects(crawlers) {
  for (const sel of $$(".crawler-select")) {
    const cur = sel.value;
    sel.replaceChildren();
    for (const c of crawlers) sel.appendChild(new Option(c.id, c.id));
    if (cur) sel.value = cur;
  }
}

async function updateBadge() {
  const events = await api("GET", "/api/v1/admin/events?limit=200");
  const since = Date.now() - 24 * 3600 * 1000;
  const n = events.filter((e) => e.severity !== "info" && new Date(e.at).getTime() > since).length;
  const badge = $("#badge");
  badge.textContent = String(n);
  badge.hidden = n === 0;
}

const severityLabel = { info: "Info", warning: "Warnung", critical: "Kritisch" };

function ago(ts) {
  const min = Math.round((Date.now() - new Date(ts).getTime()) / 60000);
  if (min < 1) return "gerade eben";
  if (min < 60) return `vor ${min} Min.`;
  const h = Math.round(min / 60);
  if (h < 48) return `vor ${h} Std.`;
  return `vor ${Math.round(h / 24)} Tagen`;
}

function renderLastDiscovery() {
  const times = networks.map((n) => n.discovery_done_at).filter(Boolean).map((t) => new Date(t).getTime());
  const box = $("#last-discovery");
  box.replaceChildren();
  if (!times.length) return;
  box.append(el("span", undefined, "dot dot-ok"), document.createTextNode(" Letzte Erkennung: " + ago(Math.max(...times))));
}

// deviceLabel names the device of an event from the current inventory:
// "IP – Alias (Hostname)", "IP – Hostname" or just the IP.
function deviceLabel(e, hosts) {
  if (!e.ip) return "";
  const h = hosts.find((x) => x.network_id === e.network_id && x.ip === e.ip);
  if (!h || (!h.custom_name && !h.hostname)) return e.ip;
  if (h.custom_name && h.hostname) return `${e.ip} – ${h.custom_name} (${h.hostname})`;
  return `${e.ip} – ${h.custom_name || h.hostname}`;
}

function sevPill(sev) {
  return el("span", severityLabel[sev] || sev, "sev sev-" + sev);
}

async function renderOverview(crawlers) {
  const [hosts, events] = await Promise.all([
    api("GET", "/api/v1/admin/hosts?network_id=0"),
    api("GET", "/api/v1/admin/events?limit=200"),
  ]);
  const since = Date.now() - 24 * 3600 * 1000;
  const recent = events.filter((e) => new Date(e.at).getTime() > since);
  const online = hosts.filter((h) => h.online).length;
  const offInfo = hosts.filter((h) => !h.online && h.offline_level === "info").length;
  const offWarn = hosts.length - online - offInfo;
  const active = crawlers.filter((c) => c.enabled);
  const warnings = recent.filter((e) => e.severity !== "info").length;

  $("#kpi-online").textContent = String(online);
  $("#kpi-new").textContent = String(recent.filter((e) => e.type === "host.new").length);
  $("#kpi-warn").textContent = String(warnings);
  $("#kpi-crawlers").textContent = String(active.filter((c) => !crawlerOnline(c)).length);

  const pill = $("#ov-warn");
  pill.textContent = `${warnings} Warnung${warnings === 1 ? "" : "en"} (24 h)`;
  pill.hidden = warnings === 0;

  const tbody = $("#ov-events");
  tbody.replaceChildren();
  for (const e of events.slice(0, 6)) {
    const tr = document.createElement("tr");
    cell(tr, "").appendChild(sevPill(e.severity));
    cell(tr, fmt(e.at), "muted nowrap");
    const td = cell(tr, "");
    td.append(el("div", e.message, "strong"), el("div", [networkName(e.network_id), deviceLabel(e, hosts)].filter(Boolean).join(" · "), "muted small"));
    tbody.appendChild(tr);
  }
  if (!events.length) emptyRow(tbody, 3, networks.length ? "Noch keine Änderungen." : "Noch kein Netz angelegt – unter „Netze & Crawler“ ein Netz anlegen.");

  // Donut: share of hosts online.
  const pct = hosts.length ? Math.round((online / hosts.length) * 100) : 0;
  const c = 2 * Math.PI * 48;
  $("#donut-arc").setAttribute("stroke-dasharray", `${(c * pct) / 100} ${c}`);
  $("#donut-pct").textContent = hosts.length ? pct + " %" : "–";
  $("#donut").setAttribute("aria-label", hosts.length ? `${pct} Prozent der Hosts online` : "Noch keine Hosts");
  $("#lg-online").textContent = String(online);
  $("#lg-info").textContent = String(offInfo);
  $("#lg-warn").textContent = String(offWarn);
  const enabledNets = networks.filter((n) => n.enabled);
  $("#ov-discover").disabled = !enabledNets.length;
  $("#ov-portscan").disabled = !enabledNets.some((n) => n.discovery_done_at);

  const list = $("#ov-crawlers");
  list.replaceChildren();
  for (const cr of crawlers) {
    const li = document.createElement("li");
    const [label, cls] = crawlerState(cr);
    const nets = networks.filter((n) => n.crawler_id === cr.id).map((n) => n.name).join(", ");
    li.append(el("span", undefined, "dot " + (cls === "status-completed" ? "dot-ok" : cls === "status-expired" ? "dot-bad" : "dot-warn")),
      el("span", cr.id, "strong"), el("span", nets ? "· " + nets : "", "muted"), el("span", label, "push " + cls));
    list.appendChild(li);
  }
  if (!crawlers.length) list.appendChild(el("li", "Noch kein Crawler angelegt.", "hint"));
}

async function scanAll(kind, btn) {
  const targets = networks.filter((n) => n.enabled && (kind === "discovery" || n.discovery_done_at));
  const msg = $("#ov-scan-msg");
  btn.disabled = true;
  try {
    await Promise.all(targets.map((n) => api("POST", `/api/v1/admin/networks/${n.id}/scan`, { kind })));
    msg.className = "hint";
    msg.textContent = `${kind === "discovery" ? "Erkennung" : "Portscan"} für ${targets.length} Netz${targets.length === 1 ? "" : "e"} geplant. Die Crawler holen die Jobs beim nächsten Abfragen ab.`;
  } catch (e) {
    msg.className = "error";
    msg.textContent = "Nicht möglich: " + e.message;
  }
  msg.hidden = false;
  btn.disabled = false;
}

async function renderEvents() {
  const nid = $("#ev-network").value;
  const baseline = $("#ev-baseline").checked ? "&baseline=1" : "";
  const [events, hosts] = await Promise.all([
    api("GET", `/api/v1/admin/events?limit=200&network_id=${nid}${baseline}`),
    api("GET", `/api/v1/admin/hosts?network_id=${nid}`),
  ]);
  const tbody = $("#events");
  tbody.replaceChildren();
  const seen = new Set();
  for (const e of events) {
    const tr = document.createElement("tr");
    cell(tr, fmt(e.at));
    cell(tr, networkName(e.network_id));
    const td = cell(tr, "");
    td.appendChild(el("span", severityLabel[e.severity] || e.severity, "sev sev-" + e.severity));
    cell(tr, "", "device").appendChild(deviceLink(e, hosts));
    const msg = cell(tr, e.message);
    if (e.baseline) msg.appendChild(el("span", " Initialbestand", "hint"));
    quietControl(msg, e, hosts.find((x) => x.network_id === e.network_id && x.ip === e.ip), seen);
    tbody.appendChild(tr);
  }
  if (!events.length) {
    emptyRow(tbody, 5, networks.length
      ? "Noch keine Änderungen. Der Initialbestand ist ausgeblendet (Haken oben rechts)."
      : "Noch kein Netz angelegt – unter „Netze“ ein Netz anlegen.");
  }
}

// hostName renders a host's name: the custom name (marked, with the
// discovered hostname as tooltip) or the discovered hostname.
function hostName(h) {
  if (h.custom_name) {
    const span = el("span", h.custom_name, "custom-name");
    span.title = "Eigener Name – gefundener Hostname: " + (h.hostname || "keiner");
    return span;
  }
  return document.createTextNode(h.hostname || "–");
}

function hostStatus(h) {
  return h.online ? ["online", "status-completed"]
    : ["offline (" + (severityLabel[h.offline_level] || h.offline_level) + ")", "status-expired"];
}

// importantBox is a checkbox for h's "important" flag. Table row and
// detail panel show the same flag, so a change updates every box of h.
function importantBox(h, onError) {
  const box = document.createElement("input");
  box.type = "checkbox";
  box.checked = h.important;
  box.dataset.host = `${h.network_id}/${h.ip}`;
  box.addEventListener("change", async () => {
    try {
      await api("POST", "/api/v1/admin/hosts/important", { network_id: h.network_id, ip: h.ip, important: box.checked });
      h.important = box.checked;
      for (const b of $$(`input[data-host="${box.dataset.host}"]`)) b.checked = h.important;
    } catch (e) {
      box.checked = !box.checked;
      if (onError) onError(e);
    }
  });
  return box;
}


// osCell shows the inferred operating system; the reasons are its tooltip.
function osText(h) {
  if (!h.os) return "–";
  return h.os.name + (h.os.certain ? "" : " ?");
}
function osTitle(h) {
  if (!h.os) return "Kein Hinweis auf das Betriebssystem (z. B. noch keine Diensterkennung).";
  return (h.os.certain ? "" : "Vermutung, nur schwacher Hinweis. ") + "Abgeleitet aus: " + h.os.reasons.join("; ");
}

let hostList = [];
let hostOS = ""; // family filter of the inventory, "" = all, "none" = unknown

async function renderHosts() {
  const nid = $("#host-network").value;
  hostList = await api("GET", `/api/v1/admin/hosts?network_id=${nid}`);
  renderHostTable();
}

function renderHostTable() {
  const all = hostList;
  // Chips: all, one per OS family found, unknown.
  const counts = new Map();
  for (const h of all) {
    const k = h.os ? h.os.family : "none";
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  if (hostOS && !counts.has(hostOS)) hostOS = "";
  const chips = $("#host-chips");
  chips.replaceChildren();
  const labels = new Map(all.filter((h) => h.os).map((h) => [h.os.family, h.os.family_label]));
  const keys = [...labels.keys()].sort((a, b) => counts.get(b) - counts.get(a) || labels.get(a).localeCompare(labels.get(b)));
  const chip = (key, text) => {
    const b = el("button", `${text} ${key === "" ? all.length : counts.get(key)}`, "chip" + (hostOS === key ? " active" : ""));
    b.type = "button";
    b.setAttribute("aria-pressed", String(hostOS === key));
    b.addEventListener("click", () => { hostOS = key; renderHostTable(); });
    chips.appendChild(b);
  };
  if (labels.size) {
    chip("", "Alle");
    for (const k of keys) chip(k, labels.get(k));
    if (counts.has("none")) chip("none", "Unbekannt");
  }
  chips.hidden = !labels.size;

  const hosts = all.filter((h) => !hostOS || (h.os ? h.os.family : "none") === hostOS);
  const tbody = $("#hosts");
  tbody.replaceChildren();
  for (const h of hosts) {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    cell(tr, networkName(h.network_id));
    cell(tr, h.ip, "mono");
    cell(tr, "").appendChild(hostName(h));
    cell(tr, osText(h), h.os ? (h.os.certain ? "" : "muted") : "muted").title = osTitle(h);
    const [status, cls] = hostStatus(h);
    cell(tr, "").appendChild(el("span", status, "pill " + cls));
    cell(tr, h.ports_scanned_at ? (h.ports.map((p) => p.port).join(", ") || "keine") : "noch kein Portscan");
    cell(tr, fmt(h.first_seen));
    cell(tr, fmt(h.last_seen));
    const td = cell(tr, "");
    const box = importantBox(h);
    box.addEventListener("click", (ev) => ev.stopPropagation());
    td.appendChild(box);
    const open = () => openDevice(h.network_id, h.ip);
    tr.tabIndex = 0; // keyboard: Tab to a row, Enter opens it
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (ev) => {
      if (ev.target === tr && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); open(); }
    });
    tbody.appendChild(tr);
  }
  if (!hosts.length) emptyRow(tbody, 9, "Noch keine Hosts – die erste Host-Erkennung läuft nach dem Anlegen eines Netzes.");
}

// ---- Device page: one host with its history, ports and events. Its
// address is #/geraet/<network id>/<ip>, so the browser's back button and
// links work.

let device = null; // { network_id, ip } shown on the device page

function deviceHash(networkID, ip) { return `#/geraet/${networkID}/${encodeURIComponent(ip)}`; }

function openDevice(networkID, ip) { location.hash = deviceHash(networkID, ip); }

// routeFromHash shows the device page if the address names a device.
function routeFromHash() {
  const m = location.hash.match(/^#\/geraet\/(\d+)\/(.+)$/);
  if (!m) return false;
  device = { network_id: Number(m[1]), ip: decodeURIComponent(m[2]) };
  selectTab("device");
  return true;
}

// deviceLink is a link to the device page with the device label as text.
function deviceLink(e, hosts) {
  const text = deviceLabel(e, hosts);
  if (!text) return document.createTextNode("");
  const a = el("a", text, "device-link");
  a.href = deviceHash(e.network_id, e.ip);
  return a;
}

function stat(label, value, sub, cls) {
  const box = el("div", undefined, "stat" + (cls ? " " + cls : ""));
  box.append(el("span", label, "stat-label"), el("span", value, "stat-value"), el("span", sub, "stat-sub"));
  return box;
}

async function renderDevice() {
  const view = $("#device-view");
  // Do not throw away a name the user is typing (auto refresh).
  const input = $("#host-name");
  if (input && view.contains(input) && (document.activeElement === input || input.value !== input.dataset.saved)) return;
  if (!device) { selectTab("hosts"); return; }
  const [hosts, events] = await Promise.all([
    api("GET", `/api/v1/admin/hosts?network_id=${device.network_id}`),
    api("GET", `/api/v1/admin/events?limit=1000&baseline=1&network_id=${device.network_id}&ip=${encodeURIComponent(device.ip)}`),
  ]);
  const h = hosts.find((x) => x.ip === device.ip);
  const back = el("a", "‹ Inventar", "back-link");
  back.href = "#";
  back.addEventListener("click", (ev) => { ev.preventDefault(); location.hash = ""; });
  if (!h) {
    view.replaceChildren(back, el("p", `Gerät ${device.ip} gibt es in diesem Netz nicht (mehr).`, "hint"));
    return;
  }
  const name = h.custom_name || h.hostname || h.ip;
  $("#page-title").textContent = name;
  $("#page-sub").textContent = [h.ip, h.custom_name && h.hostname ? h.hostname : "", networkName(h.network_id)].filter(Boolean).join(" · ");
  const st = deviceStats(h, events, timelineHours);
  const rangeLabel = timelineRanges.find(([, hrs]) => hrs === timelineHours)[0];
  const parts = [];

  // Head: back link, status, important flag, custom name.
  const head = el("div", undefined, "device-head");
  const [status, cls] = hostStatus(h);
  const left = el("div", undefined, "device-head-left");
  left.append(back, el("span", status, "pill " + cls));
  if (h.important) left.appendChild(el("span", "wichtig", "pill status-pending"));
  const right = el("div", undefined, "device-head-right");
  const msg = el("p", undefined, "hint");
  msg.hidden = true;
  const imp = el("label", undefined, "inline");
  const impBox = importantBox(h, (e) => message(msg, "Fehler: " + e.message, true));
  const net = networks.find((n) => n.id === h.network_id);
  imp.title = `Fehlt das Gerät länger als ${net ? every(net.offline_critical_minutes) : "die Schwelle des Netzes"}, meldet NetCrawl das als „Kritisch“. Sinnvoll für Router, NAS, Server oder Kameras.`;
  imp.append(impBox, el("span", "Wichtiges Gerät"));
  const form = document.createElement("form");
  form.className = "row name-form";
  const nameInput = document.createElement("input");
  nameInput.id = "host-name";
  nameInput.maxLength = 64;
  nameInput.value = h.custom_name;
  nameInput.dataset.saved = h.custom_name;
  nameInput.placeholder = h.hostname || "Eigener Name, z. B. Drucker Büro";
  nameInput.setAttribute("aria-label", "Eigener Name");
  nameInput.title = "Eigener Name – wird statt des gefundenen Hostnamens angezeigt";
  const save = el("button", "Name speichern", "ghost");
  save.type = "submit";
  form.append(nameInput, save);
  if (h.custom_name) {
    const reset = el("button", "Gefundenen Namen verwenden", "ghost");
    reset.type = "button";
    reset.addEventListener("click", () => setName(""));
    form.appendChild(reset);
  }
  async function setName(value) {
    try {
      await api("POST", "/api/v1/admin/hosts/name", { network_id: h.network_id, ip: h.ip, name: value });
      nameInput.dataset.saved = nameInput.value = value.trim();
      await renderDevice();
    } catch (e) { message(msg, "Fehler: " + e.message, true); }
  }
  form.addEventListener("submit", (ev) => { ev.preventDefault(); setName(nameInput.value); });
  right.append(imp, form);
  head.append(left, right);
  parts.push(head, msg);

  // Key figures for the chosen range.
  const kpis = el("div", undefined, "stats");
  const known = st.now - Math.max(st.start, st.first);
  const avail = known > 0 ? st.seenMs / known : 1;
  const pct = (avail * 100).toFixed(avail >= 0.9995 ? 0 : 1).replace(".", ",") + " %";
  kpis.appendChild(stat(`Gesehen (${rangeLabel})`, pct,
    h.online ? "zuletzt gesehen " + ago(h.last_seen) : "fehlt seit " + fmt(h.last_seen), avail < 0.9 ? "bad" : avail < 0.999 ? "warn" : "ok"));
  const longest = st.gapsInRange.reduce((m, [f, t]) => Math.max(m, t - f), 0);
  kpis.appendChild(stat(`Ausfälle (${rangeLabel})`, String(st.gapsInRange.length),
    st.gapsInRange.length ? `längster: ${span(longest)}` : "keine", st.gapsInRange.length ? "warn" : "ok"));
  const quietOpen = h.ports.filter((p) => h.quiet_ports.includes(p.port)).length;
  kpis.appendChild(stat("Offene Ports", h.ports_scanned_at ? String(h.ports.length) : "–",
    !h.ports_scanned_at ? "noch kein Portscan" : quietOpen ? `${quietOpen} davon ohne Reporting` : "letzter Scan " + ago(h.ports_scanned_at)));
  const changes = events.filter((e) => (e.type === "port.opened" || e.type === "port.closed") && !e.baseline && ms(e.at) >= st.start);
  const silent = changes.filter((e) => e.quiet).length;
  kpis.appendChild(stat(`Port-Änderungen (${rangeLabel})`, String(changes.length), silent ? `${silent} davon nicht gemeldet` : "alle gemeldet"));
  parts.push(kpis);

  // Timeline.
  const tl = el("section", undefined, "card timeline");
  renderTimeline(tl, h, events, () => renderDevice());
  parts.push(tl);

  // Ports (open now or in the range) and events side by side.
  const cols = el("div", undefined, "device-cols");
  const portCard = el("section", undefined, "card");
  portCard.appendChild(el("h3", "Ports"));
  const shown = [...new Set([...h.ports.map((p) => p.port), ...st.ports])];
  const byCat = (p) => { const cur = h.ports.find((x) => x.port === p); return catRank(cur && cur.service ? cur.service.category : "other"); };
  shown.sort((a, b) => (h.ports.some((x) => x.port === b) - h.ports.some((x) => x.port === a)) || byCat(a) - byCat(b) || a - b);
  if (!shown.length) portCard.appendChild(el("p", h.ports_scanned_at ? "Keine offenen Ports." : "Noch kein Portscan für dieses Gerät.", "hint"));
  else {
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const t of ["Port", "Dienst", `Offen (${rangeLabel})`, "Status", ""]) hr.appendChild(el("th", t));
    thead.appendChild(hr);
    const tbody = document.createElement("tbody");
    for (const port of shown) {
      const cur = h.ports.find((x) => x.port === port);
      const tr = document.createElement("tr");
      cell(tr, String(port), "mono");
      const svc = cell(tr, "");
      if (cur) {
        svc.appendChild(serviceLabel(cur.service));
        if (cur.service) svc.append(" ", el("span", cur.service.category_label, "pill cat cat-" + cur.service.category));
      } else svc.appendChild(el("span", "–", "muted"));
      const share = (st.spans.get(port) || []).reduce((sum, [f, t]) => sum + Math.max(0, Math.min(t, st.now) - Math.max(f, st.start)), 0) / (st.now - st.start);
      const sc = cell(tr, "", "nowrap");
      const mini = el("span", undefined, "mini");
      const fill = el("i");
      fill.style.width = Math.max(share * 100, share > 0 ? 2 : 0) + "%";
      mini.appendChild(fill);
      sc.append(mini, " ", el("span", Math.round(share * 100) + " %", "muted small"));
      const spans = st.spans.get(port) || [];
      const lastClose = spans.length ? Math.max(...spans.map(([, t]) => t)) : 0;
      const day = (t) => new Date(t).toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit", year: "2-digit" });
      const stc = cell(tr, cur ? "offen seit " + day(cur.first_seen) : "zu seit " + day(lastClose), "nowrap" + (cur ? "" : " muted"));
      stc.title = cur ? "offen seit " + fmt(cur.first_seen) : "zuletzt offen bis " + fmt(lastClose);
      cell(tr, "", "bell-cell").appendChild(reportToggle(h.network_id, h.ip, port, h.quiet_ports.includes(port), () => renderDevice()));
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    portCard.appendChild(table);
  }
  quietPortsSection(h, portCard);

  const facts = el("dl", undefined, "facts");
  const fact = (k, v, c) => { facts.append(el("dt", k), el("dd", v, c)); };
  fact("Netz", networkName(h.network_id));
  fact("IP-Adresse", h.ip, "mono");
  fact("Gefundener Hostname", h.hostname || "keiner (kein Reverse-DNS-Eintrag)");
  fact("Eigener Name", h.custom_name || "–");
  fact("Betriebssystem", h.os ? (h.os.certain ? h.os.name : h.os.name + " (vermutlich)") : "unbekannt");
  if (h.os) facts.appendChild(el("dd", "aus " + h.os.reasons.join("; "), "muted small"));
  fact("Zuerst gesehen", fmt(h.first_seen));
  fact("Zuletzt gesehen", fmt(h.last_seen));
  fact("Letzter Portscan", h.ports_scanned_at ? fmt(h.ports_scanned_at) : "noch keiner");
  const factCard = el("section", undefined, "card");
  factCard.append(el("h3", "Stammdaten"), facts);

  const evCard = el("section", undefined, "card");
  evCard.appendChild(el("h3", "Ereignisse"));
  if (!events.length) evCard.appendChild(el("p", "Keine Ereignisse.", "hint"));
  else {
    const list = el("div", undefined, "ev-list");
    const seen = new Set();
    // On the device's own page its name in every message is noise: drop
    // the IP and a following "(name)" if it is one of the device's names
    // (other parentheses, e.g. "(http)", are services and stay).
    const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const names = [h.custom_name && h.hostname ? `${h.custom_name}, ${h.hostname}` : "", h.custom_name, h.hostname].filter(Boolean).map(esc);
    const ipRe = new RegExp("\\s?(?:auf |für )?" + esc(h.ip) + "(?!\\d)" + (names.length ? `(?: \\((?:${names.join("|")})\\))?` : ""));
    const shortMsg = (e) => e.message.replace(/ – Reporting deaktiviert$/, "").replace(ipRe, "");
    let shown = 0;
    const more = el("button", "", "ghost small");
    more.type = "button";
    const page = () => {
      const next = events.slice(shown, shown + 15);
      for (const e of next) {
        const row = el("div", undefined, "ev-row");
        row.appendChild(el("span", fmt(e.at), "muted small"));
        const body = el("span", undefined);
        body.append(el("span", severityLabel[e.severity] || e.severity, "sev sev-" + e.severity), " ", shortMsg(e));
        if (e.baseline) body.appendChild(el("span", " Initialbestand", "hint"));
        quietControl(body, e, h, seen);
        row.appendChild(body);
        list.appendChild(row);
      }
      shown += next.length;
      more.textContent = `Mehr anzeigen (${events.length - shown} weitere)`;
      more.hidden = shown >= events.length;
    };
    more.addEventListener("click", page);
    page();
    evCard.append(list, more);
  }
  const colLeft = el("div", undefined, "device-col");
  colLeft.append(portCard, factCard);
  const colRight = el("div", undefined, "device-col");
  colRight.appendChild(evCard);
  cols.append(colLeft, colRight);
  parts.push(cols);
  view.replaceChildren(...parts);
}

// --- Ports marked as OK ("quiet"): they may open and close without a
// notification. Marked from an event, for several hosts at once.

// eventPort returns the port of a port.opened/closed event, else 0.
function eventPort(e) {
  if (e.baseline || (e.type !== "port.opened" && e.type !== "port.closed")) return 0;
  return (e.details && e.details.port) || 0;
}

// bellIcon is a bell, crossed out when off.
function bellIcon(off) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const paths = ["M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9", "M10.3 21a1.9 1.9 0 0 0 3.4 0"];
  if (off) paths.push("M3 3l18 18");
  for (const d of paths) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  }
  return svg;
}

// reportToggle is an icon button for the reporting of one port on one
// host: a bell (reported; click opens the dialog to turn it off) or a
// crossed-out bell (off; click turns it on again).
function reportToggle(networkID, ip, port, quiet, onChange) {
  const btn = el("button", undefined, "report-toggle" + (quiet ? " off" : ""));
  btn.type = "button";
  btn.title = quiet
    ? `Reporting für Port ${port} ist aus: Auf/Zu wird protokolliert, aber nicht gemeldet.\nKlicken, um es wieder zu aktivieren.`
    : `Änderungen an Port ${port} werden gemeldet.\nKlicken, um das Reporting zu deaktivieren (z. B. für Backup-Ports).`;
  btn.setAttribute("aria-label", quiet ? `Reporting für Port ${port} aktivieren` : `Reporting für Port ${port} deaktivieren`);
  btn.appendChild(bellIcon(quiet));
  btn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    if (!quiet) { openQuietDialog(networkID, ip, port); return; }
    btn.disabled = true;
    try {
      await api("POST", "/api/v1/admin/hosts/quiet-port", { network_id: networkID, port, ips: [ip], quiet: false });
      await onChange();
    } catch (err) { btn.disabled = false; alert("Fehler: " + err.message); }
  });
  return btn;
}

// afterQuietChange refreshes what shows reporting state.
async function afterQuietChange(networkID, ip) {
  if (currentTab === "events") await renderEvents();
  if (currentTab === "device") await renderDevice();
}

// quietControl adds the reporting bell to the message cell of a port
// event: a button on the newest event per device and port, a plain
// marker on older events that were not reported. Host h is from the
// current inventory. seen holds "network/ip/port" of rows that already
// got a button (lists are newest first).
function quietControl(td, e, h, seen) {
  const port = eventPort(e);
  if (!port) return;
  if (e.quiet && td.firstChild && td.firstChild.nodeType === Node.TEXT_NODE) {
    td.firstChild.textContent = td.firstChild.textContent.replace(/ – Reporting deaktiviert$/, "");
  }
  const key = e.network_id + "/" + e.ip + "/" + port;
  const first = !seen.has(key);
  seen.add(key);
  if (first && h) {
    td.append(" ", reportToggle(e.network_id, e.ip, port, h.quiet_ports.includes(port), () => afterQuietChange(e.network_id, e.ip)));
  } else if (e.quiet) {
    const mark = el("span", undefined, "report-mark");
    mark.title = "Diese Änderung wurde nicht gemeldet (Reporting für den Port war aus).";
    mark.appendChild(bellIcon(true));
    td.append(" ", mark);
  }
}

// quietPortsSection lists h's ports marked as OK in the host panel, with
// a button to undo each and a field to mark another port.
function quietPortsSection(h, box) {
  box.appendChild(el("h3", "Ports ohne Reporting"));
  box.appendChild(el("p", "Diese Ports dürfen auf- und zugehen (z. B. für Backups). Das steht weiter in den Ereignissen, wird aber nicht gemeldet. Andere Ports dieses Geräts werden wie gewohnt gemeldet.", "help"));
  const msg = el("p", undefined, "hint");
  msg.hidden = true;
  if (h.quiet_ports.length) {
    const row = el("div", undefined, "quiet-list");
    for (const port of h.quiet_ports) {
      const chip = el("span", undefined, "quiet-item");
      chip.append(reportToggle(h.network_id, h.ip, port, true, () => reloadHost(h)), el("span", `Port ${port}`, "mono"));
      row.appendChild(chip);
    }
    box.appendChild(row);
  } else {
    box.appendChild(el("p", "Keine – alle Port-Änderungen werden gemeldet.", "hint"));
  }
  const form = document.createElement("form");
  form.className = "row";
  const label = el("label", "Reporting für weiteren Port deaktivieren");
  const input = document.createElement("input");
  input.type = "number";
  input.min = "1";
  input.max = "65535";
  input.placeholder = "z. B. 22";
  input.className = "port-input";
  label.appendChild(input);
  const add = el("button", "Weiter …", "ghost");
  add.type = "submit";
  form.append(label, add);
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const port = Number(input.value);
    if (!Number.isInteger(port) || port < 1 || port > 65535) { message(msg, "Bitte eine Portnummer von 1 bis 65535 eingeben.", true); return; }
    openQuietDialog(h.network_id, h.ip, port);
  });
  box.append(form, msg);
}

// reloadHost refreshes the page that shows h.
async function reloadHost(h) {
  if (currentTab === "device") await renderDevice();
  else if (currentTab === "hosts") await renderHosts();
}

// openQuietDialog asks on which hosts port should count as OK: the host
// the user came from, plus every host of the network on which the same
// port opened or closed in the last 7 days (pre-selected).
async function openQuietDialog(networkID, ip, port) {
  const dlg = $("#quiet-dialog");
  const box = $("#quiet-body");
  const msg = $("#quiet-msg");
  msg.hidden = true;
  $("#quiet-title").textContent = `Reporting für Port ${port} deaktivieren`;
  box.replaceChildren(el("p", "Lade …", "hint"));
  if (!dlg.open) dlg.showModal();

  let changes, hosts;
  try {
    [changes, hosts] = await Promise.all([
      api("GET", `/api/v1/admin/hosts/port-changes?network_id=${networkID}&port=${port}`),
      api("GET", `/api/v1/admin/hosts?network_id=${networkID}`),
    ]);
  } catch (e) { box.replaceChildren(el("p", "Fehler: " + e.message, "error")); return; }
  const host = hosts.find((x) => x.ip === ip);
  if (!changes.some((c) => c.ip === ip) && host) {
    changes.unshift({ ip, name: host.custom_name || host.hostname, changes: 0, quiet: host.quiet_ports.includes(port), open: host.ports.some((p) => p.port === port) });
  }
  // The host the user came from first.
  changes.sort((a, b) => (b.ip === ip) - (a.ip === ip));

  box.replaceChildren(el("p", `Auf den gewählten Geräten darf Port ${port} auf- und zugehen, ohne dass NetCrawl meldet. Es bleibt in den Ereignissen sichtbar (Stufe „Info“, mit Hinweis „Reporting deaktiviert“). Andere Ports und andere Geräte werden weiter gemeldet.`, "help"));
  if (changes.length > 1) box.appendChild(el("p", `Port ${port} ist in den letzten 7 Tagen auch auf diesen Geräten auf- oder zugegangen:`, "help"));
  const list = el("div", undefined, "quiet-hosts");
  for (const c of changes) {
    const lab = el("label", undefined, "inline");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = c.ip;
    cb.checked = !c.quiet;
    cb.disabled = c.quiet;
    const text = el("span");
    const title = el("strong");
    title.appendChild(el("span", c.ip, "mono"));
    const hh = hosts.find((x) => x.ip === c.ip);
    const alias = hh ? hh.custom_name : "";
    const found = hh ? hh.hostname : c.name;
    if (alias || found) title.append(" – " + (alias || found));
    if (alias && found) title.appendChild(el("span", ` (${found})`, "hint"));
    const facts = [];
    if (c.quiet) facts.push("Reporting bereits deaktiviert");
    if (c.changes) facts.push(c.changes === 1 ? "1 Änderung" : `${c.changes} Änderungen`);
    facts.push(c.open ? "gerade offen" : "gerade zu");
    text.append(title, el("span", facts.join(" · "), "help"));
    lab.append(cb, text);
    list.appendChild(lab);
  }
  box.appendChild(list);

  const save = $("#quiet-save");
  save.onclick = async () => {
    const ips = $$("#quiet-body input[type=checkbox]:checked:not(:disabled)").map((b) => b.value);
    if (!ips.length) { message(msg, "Kein Gerät ausgewählt.", true); return; }
    save.disabled = true;
    try {
      await api("POST", "/api/v1/admin/hosts/quiet-port", { network_id: networkID, port, ips, quiet: true });
      dlg.close();
      if (currentTab === "events") await renderEvents();
      if (currentTab === "device") await renderDevice();
    } catch (e) { message(msg, "Fehler: " + e.message, true); }
    finally { save.disabled = false; }
  };
}

function setupQuietDialog() {
  const dlg = $("#quiet-dialog");
  $("#quiet-cancel").addEventListener("click", () => dlg.close());
  dlg.addEventListener("click", (ev) => { if (ev.target === dlg) dlg.close(); });
}

// --- Host timeline: when the device was seen and which ports were open,
// rebuilt from the host's absences and its events.

const timelineRanges = [["24 Std.", 24], ["7 Tage", 7 * 24], ["30 Tage", 30 * 24]];
let timelineHours = 7 * 24;

// span formats a duration in ms: "45 Min.", "3 Std. 10 Min.", "2 Tage 4 Std.".
function span(ms) {
  const min = Math.max(1, Math.round(ms / 60000));
  if (min < 60) return `${min} Min.`;
  const h = Math.floor(min / 60), m = min % 60;
  if (h < 48) return m ? `${h} Std. ${m} Min.` : `${h} Std.`;
  const d = Math.floor(h / 24), rh = h % 24;
  return rh ? `${d} Tage ${rh} Std.` : `${d} Tage`;
}

const ms = (ts) => new Date(ts).getTime();

// hostGaps returns the stretches in which h was not seen: stored
// absences, offline events from before absences were recorded, and the
// current absence if it missed the network's last discovery run.
function hostGaps(h, events, now) {
  const gaps = h.absences.map((a) => [ms(a.from), ms(a.to)]);
  const asc = [...events].reverse();
  for (let i = 0; i < asc.length; i++) {
    const e = asc[i];
    if (e.type !== "host.offline" || !e.details || !e.details.last_seen) continue;
    const from = ms(e.details.last_seen);
    // Back: the host.back event, else the next sign of life (any later
    // event, or the last sighting if the host is online now).
    const later = asc.slice(i + 1);
    const back = later.find((x) => x.type === "host.back") || (h.offline_level ? null : later.find((x) => x.type !== "host.offline"));
    gaps.push([from, back ? ms(back.at) : h.offline_level ? now : ms(h.last_seen)]);
  }
  const net = networks.find((n) => n.id === h.network_id);
  if (net && net.discovery_done_at && ms(h.last_seen) < ms(net.discovery_done_at)) gaps.push([ms(h.last_seen), now]);
  // Merge overlaps.
  gaps.sort((a, b) => a[0] - b[0]);
  const out = [];
  for (const g of gaps) {
    const last = out[out.length - 1];
    if (last && g[0] <= last[1]) last[1] = Math.max(last[1], g[1]);
    else out.push([...g]);
  }
  return out;
}

// portSpans returns, per port, the stretches in which it was open, from
// the port baseline, port.opened/closed events and the open ports now.
function portSpans(h, events, now) {
  const spans = new Map(); // port -> [[from, to]]
  const open = new Map(); // port -> since
  const add = (port, from, to) => {
    if (!spans.has(port)) spans.set(port, []);
    spans.get(port).push([from, to]);
  };
  const firstScan = events.length ? Math.min(...events.map((e) => ms(e.at))) : now;
  for (const e of [...events].reverse()) {
    const d = e.details || {};
    const at = ms(e.at);
    if (e.type === "ports.baseline") for (const p of d.ports || []) if (!open.has(p)) open.set(p, at);
    if (e.type === "port.opened" && d.port && !open.has(d.port)) open.set(d.port, at);
    if (e.type === "port.closed" && d.port) {
      // Closed without a known opening: open since the start of the data.
      add(d.port, open.has(d.port) ? open.get(d.port) : firstScan, at);
      open.delete(d.port);
    }
  }
  for (const p of h.ports) add(p.port, open.has(p.port) ? Math.min(open.get(p.port), ms(p.first_seen)) : ms(p.first_seen), now);
  return spans;
}

// deviceStats computes what the device page shows for the last `hours`.
function deviceStats(h, events, hours) {
  const now = Date.now();
  const start = now - hours * 3600 * 1000;
  const first = ms(h.first_seen);
  const gaps = hostGaps(h, events, now);
  const hostBars = [];
  let cursor = first;
  for (const [from, to] of gaps) {
    if (from > cursor) hostBars.push([cursor, from, "on"]);
    hostBars.push([from, to, "off"]);
    cursor = Math.max(cursor, to);
  }
  if (cursor < now) hostBars.push([cursor, now, "on"]);
  const clip = ([f, t]) => Math.max(0, Math.min(t, now) - Math.max(f, start));
  const seenMs = hostBars.filter((b) => b[2] === "on").reduce((sum, b) => sum + clip(b), 0);
  const spans = portSpans(h, events, now);
  const ports = [...spans.keys()].filter((p) => spans.get(p).some(([, to]) => to > start)).sort((a, b) => a - b);
  return { now, start, first, gaps, gapsInRange: gaps.filter(([, t]) => t > start), hostBars, seenMs, spans, ports };
}

// renderTimeline draws the history of h into box. onRange is called after
// the range was changed (default: redraw only the timeline).
function renderTimeline(box, h, events, onRange) {
  box.replaceChildren();
  const head = el("div", undefined, "title-row");
  head.appendChild(el("h3", "Verlauf"));
  const pick = el("div", undefined, "seg");
  for (const [label, hours] of timelineRanges) {
    const b = el("button", label, hours === timelineHours ? "active" : "");
    b.type = "button";
    b.setAttribute("aria-pressed", String(hours === timelineHours));
    b.addEventListener("click", () => {
      timelineHours = hours;
      if (onRange) onRange(); else renderTimeline(box, h, events);
    });
    pick.appendChild(b);
  }
  head.appendChild(pick);
  box.appendChild(head);

  const st = deviceStats(h, events, timelineHours);
  const { now, start } = st;
  const total = now - start;
  const pos = (t) => ((Math.min(Math.max(t, start), now) - start) / total) * 100;
  const chart = el("div", undefined, "tl");

  function row(label, sub, bars, cls) {
    const r = el("div", undefined, "tl-row " + (cls || ""));
    const l = el("div", undefined, "tl-label");
    l.appendChild(el("span", label, "mono"));
    if (sub) l.appendChild(el("span", " " + sub, "muted small"));
    l.title = label + (sub ? " " + sub : "");
    const track = el("div", undefined, "tl-track");
    for (const [from, to, kind, tip] of bars) {
      if (to <= start || from >= now) continue;
      const bar = el("div", undefined, "tl-bar " + kind);
      bar.style.left = pos(from) + "%";
      bar.style.width = Math.max(pos(to) - pos(from), 0.4) + "%";
      bar.title = tip;
      track.appendChild(bar);
    }
    r.append(l, track);
    chart.appendChild(r);
  }
  const when = (from, to) => `${fmt(from)} – ${to >= now - 60000 ? "jetzt" : fmt(to)} (${span(to - from)})`;

  row("Gerät", "", st.hostBars.map(([f, t, kind]) => [f, t, kind, (kind === "on" ? "Gesehen: " : "Nicht gesehen: ") + when(f, t)]), "tl-host");
  for (const p of st.ports) {
    const cur = h.ports.find((x) => x.port === p);
    const name = cur && cur.service ? cur.service.name : "";
    const quiet = h.quiet_ports.includes(p);
    const bars = st.spans.get(p).map(([from, to]) => [from, to, "open" + (quiet ? " quiet" : ""), `Port ${p} offen: ${when(from, to)}`]);
    row(String(p), name + (quiet ? " · ohne Reporting" : ""), bars);
  }
  if (!st.ports.length) chart.appendChild(el("p", h.ports_scanned_at ? "Im gewählten Zeitraum keine offenen Ports." : "Noch kein Portscan.", "hint"));

  const axis = el("div", undefined, "tl-row tl-axis");
  axis.appendChild(el("div", "", "tl-label"));
  const ticks = el("div", undefined, "tl-track");
  const n = timelineHours <= 24 ? 6 : timelineHours <= 168 ? 7 : 6;
  for (let i = 0; i <= n; i++) {
    const d = new Date(start + (total * i) / n);
    const text = timelineHours <= 24
      ? d.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })
      : d.toLocaleDateString("de-DE", { day: "2-digit", month: "2-digit" });
    const tick = el("span", i === n ? "jetzt" : text, "tl-tick");
    tick.style.left = (i / n) * 100 + "%";
    ticks.appendChild(tick);
  }
  axis.appendChild(ticks);
  chart.appendChild(axis);
  box.appendChild(chart);

  const legend = el("p", undefined, "tl-legend hint");
  legend.append(el("span", "", "tl-key on"), " gesehen ", el("span", "", "tl-key off"), " nicht gesehen ",
    el("span", "", "tl-key open"), " Port offen – Maus über einen Balken zeigt die Zeiten. Vor dem ersten Fund bleibt die Zeile leer.");
  box.appendChild(legend);
}

// every formats an interval in minutes: "30 Min.", "2 Std.", "90 Min.".
function every(min) {
  return min % 60 === 0 ? `${min / 60} Std.` : `${min} Min.`;
}

// ---- services ----

// serviceText is "OpenSSH 9.6p1", or the protocol if the software is unknown.
function serviceText(sv) {
  if (!sv) return "";
  return sv.product ? [sv.product, sv.version].filter(Boolean).join(" ") : sv.name;
}

function serviceLabel(sv) {
  if (!sv) return el("span", "–", "muted");
  const span = el("span", serviceText(sv));
  if (sv.product) span.appendChild(el("span", " " + sv.name, "muted small"));
  span.title = [sv.extra, sv.method === "nmap" ? "erkannt mit nmap" : "erkannt über Banner/Header", sv.seen_at ? "zuletzt " + fmt(sv.seen_at) : ""]
    .filter(Boolean).join(" · ");
  return span;
}

let serviceRows = []; // one per host and port with a service
let svcGroupBy = "category"; // or "device"
let svcCategory = ""; // "" = all
const svcOpen = new Set(); // expanded software rows (category view)

// Category display order (the server assigns categories and labels).
const svcOrder = ["web", "remote", "files", "database", "mail", "network", "media", "printer", "other"];
// Own categories (not in the list) come before "Sonstiges".
const catRank = (c) => { const i = svcOrder.indexOf(c); return i < 0 ? svcOrder.length - 1.5 : i; };

async function renderServices() {
  const hosts = await api("GET", `/api/v1/admin/hosts?network_id=${$("#svc-network").value}`);
  serviceRows = [];
  for (const h of hosts) {
    for (const p of h.ports) {
      // Open ports without an identified service are listed too, under the
      // category their port number suggests.
      const sv = p.service || { name: "", product: "", version: "", extra: "", category: p.category, category_label: p.category_label, unknown: true };
      serviceRows.push({ h, port: p.port, sv });
    }
  }
  renderServiceTables();
}

function hostKey(h) { return h.network_id + "/" + h.ip; }
function softwareKey(sv) { return sv.category + "\0" + (sv.unknown ? "\u0001" : sv.product || "") + "\0" + sv.name; }
// softwareName: product, "unbekannte Software" (protocol known) or "nicht erkannt".
function softwareName(sv) { return sv.unknown ? "nicht erkannt" : sv.product || "unbekannte Software"; }
const UNKNOWN = "unknown"; // pseudo category for the "nicht erkannt" chip
const ipCompare = (a, b) => a.localeCompare(b, undefined, { numeric: true });

function renderServiceTables() {
  const q = $("#svc-filter").value.trim().toLowerCase();
  const matching = serviceRows.filter((r) => !q || [r.sv.product, r.sv.version, r.sv.name, r.sv.extra, r.sv.category_label, r.h.ip, r.h.hostname, r.h.custom_name]
    .some((v) => (v || "").toLowerCase().includes(q)));

  // Chips: one per category with services, with the number of services.
  const counts = new Map();
  const labels = new Map();
  for (const r of matching) {
    counts.set(r.sv.category, (counts.get(r.sv.category) || 0) + 1);
    labels.set(r.sv.category, r.sv.category_label);
  }
  if (svcCategory && svcCategory !== UNKNOWN && !counts.has(svcCategory)) svcCategory = "";
  const chips = $("#svc-chips");
  chips.replaceChildren();
  const chip = (cat, text) => {
    const b = el("button", text, "chip" + (svcCategory === cat ? " active" : ""));
    b.type = "button";
    b.setAttribute("aria-pressed", String(svcCategory === cat));
    b.addEventListener("click", () => { svcCategory = cat; renderServiceTables(); });
    chips.appendChild(b);
  };
  const unknown = matching.filter((r) => r.sv.unknown).length;
  if (svcCategory === UNKNOWN && !unknown) svcCategory = "";
  chip("", `Alle ${matching.length}`);
  for (const c of [...counts.keys()].sort((a, b) => catRank(a) - catRank(b))) chip(c, `${labels.get(c)} ${counts.get(c)}`);
  if (unknown) chip(UNKNOWN, `Nicht erkannt ${unknown}`);
  if (unknown) chips.lastChild.classList.add("chip-unknown");

  const rows = matching.filter((r) => !svcCategory || (svcCategory === UNKNOWN ? r.sv.unknown : r.sv.category === svcCategory));
  const box = $("#svc-groups");
  box.replaceChildren();
  if (!rows.length) {
    box.appendChild(el("p", serviceRows.length ? "Nichts gefunden." : "Noch keine Dienste erkannt – sie kommen mit dem nächsten Portscan.", "muted"));
    return;
  }
  if (svcGroupBy === "device") renderServicesByDevice(box, rows);
  else renderServicesByCategory(box, rows);
}

// group is a collapsible block with a header bar: title, a short note
// and the number of services as a badge.
function group(title, note, count) {
  const d = document.createElement("details");
  d.className = "svc-group";
  d.open = true;
  const s = document.createElement("summary");
  s.append(el("span", title, "svc-group-title"), el("span", note, "svc-group-note"),
    el("span", `${count} ${count === 1 ? "Dienst" : "Dienste"}`, "svc-group-count"));
  d.appendChild(s);
  return d;
}

function table(headers) {
  const t = document.createElement("table");
  const tr = document.createElement("tr");
  for (const h of headers) tr.appendChild(el("th", h));
  const thead = document.createElement("thead");
  thead.appendChild(tr);
  const tbody = document.createElement("tbody");
  t.append(thead, tbody);
  return [t, tbody];
}

// Category view: per category a table of all services. Software that
// runs more than once gets one row with an arrow; opened, its
// occurrences follow in the same columns.
function renderServicesByCategory(box, rows) {
  const cats = new Map();
  for (const r of rows) {
    if (!cats.has(r.sv.category)) cats.set(r.sv.category, { label: r.sv.category_label, software: new Map() });
    const sw = cats.get(r.sv.category).software;
    const k = softwareKey(r.sv);
    if (!sw.has(k)) sw.set(k, { sv: r.sv, rows: [] });
    sw.get(k).rows.push(r);
  }
  const versionOrder = (a, b) => (a.sv.version || "").localeCompare(b.sv.version || "", undefined, { numeric: true });
  for (const cat of [...cats.keys()].sort((a, b) => catRank(a) - catRank(b))) {
    const c = cats.get(cat);
    const list = [...c.software.entries()].sort(([, a], [, b]) => !!a.sv.unknown - !!b.sv.unknown ||
      !a.sv.product - !b.sv.product || (a.sv.product || a.sv.name).localeCompare(b.sv.product || b.sv.name));
    const ports = list.reduce((n, [, g]) => n + g.rows.length, 0);
    const d = group(c.label, `${list.length} Software`, ports);
    const [t, tbody] = table(["Software", "Version", "Dienst", "Gerät", "Port", "Erkannt", ""]);
    t.classList.add("svc-tree");
    for (const [k, g] of list) {
      const items = [...g.rows].sort((a, b) => versionOrder(a, b) || ipCompare(a.h.ip, b.h.ip) || a.port - b.port);
      const name = softwareName(g.sv);
      if (items.length === 1) {
        tbody.appendChild(serviceRow(items[0], name, false));
        continue;
      }
      const open = svcOpen.has(k);
      const tr = document.createElement("tr");
      tr.className = "clickable svc-parent";
      tr.tabIndex = 0;
      tr.setAttribute("aria-expanded", String(open));
      const sw = cell(tr, "", g.sv.unknown ? "muted unrecognized" : g.sv.product ? "strong" : "muted");
      sw.append(el("span", open ? "▾" : "▸", "caret"), document.createTextNode(name));
      const versions = new Set(items.map((r) => r.sv.version || "–"));
      cell(tr, versions.size === 1 ? [...versions][0] : `${versions.size} Versionen`, versions.size === 1 ? "mono" : "muted");
      cell(tr, [...new Set(items.map((r) => r.sv.name || "–"))].join(", "));
      const devices = new Set(items.map((r) => hostKey(r.h))).size;
      cell(tr, `${devices} ${devices === 1 ? "Gerät" : "Geräte"}`, "muted");
      cell(tr, [...new Set(items.map((r) => r.port))].sort((a, b) => a - b).join(", "), "mono");
      const last = items.map((r) => r.sv.seen_at).filter(Boolean).sort().pop();
      cell(tr, last ? ago(last) : "–");
      cell(tr, "", "bell-cell").appendChild(categoryButton(g.sv, items.map((r) => r.port)));
      const toggle = () => { if (open) svcOpen.delete(k); else svcOpen.add(k); renderServiceTables(); };
      tr.addEventListener("click", toggle);
      tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } });
      tbody.appendChild(tr);
      if (open) for (const r of items) tbody.appendChild(serviceRow(r, "", true));
    }
    d.appendChild(t);
    box.appendChild(d);
  }
}

// serviceRow is one occurrence: software (empty under its parent row),
// version, protocol, device, port, last seen.
function serviceRow(r, name, child) {
  const tr = document.createElement("tr");
  if (child) tr.className = "svc-child";
  const sw = cell(tr, "", r.sv.unknown ? "muted unrecognized" : r.sv.product ? "" : "muted");
  sw.append(el("span", "", "caret"), document.createTextNode(name));
  cell(tr, r.sv.version || "–", "mono").title = r.sv.extra || "";
  cell(tr, r.sv.name || "–");
  const dev = cell(tr, "");
  dev.append(el("span", r.h.ip, "mono"), document.createTextNode(" "), hostName(r.h));
  cell(tr, String(r.port), "mono");
  cell(tr, r.sv.seen_at ? ago(r.sv.seen_at) : "–").title = r.sv.unknown
    ? "Port offen, Dienst noch nicht erkannt (Kategorie nach Portnummer geschätzt)"
    : r.sv.method === "nmap" ? "erkannt mit nmap" : "erkannt über Banner/Header";
  const btn = cell(tr, "", "bell-cell");
  if (!child) btn.appendChild(categoryButton(r.sv, [r.port]));
  return tr;
}

// Device view: per device its services, sorted by category.
function renderServicesByDevice(box, rows) {
  const devices = new Map();
  for (const r of rows) {
    const k = hostKey(r.h);
    if (!devices.has(k)) devices.set(k, { h: r.h, rows: [] });
    devices.get(k).rows.push(r);
  }
  for (const { h, rows: list } of [...devices.values()].sort((a, b) => ipCompare(a.h.ip, b.h.ip))) {
    const name = h.custom_name || h.hostname;
    const d = group(h.ip + (name ? " " + name : ""), networkName(h.network_id), list.length);
    const [t, tbody] = table(["Port", "Kategorie", "Software", "Version", "Dienst", ""]);
    for (const r of list.sort((a, b) => catRank(a.sv.category) - catRank(b.sv.category) || a.port - b.port)) {
      const tr = document.createElement("tr");
      cell(tr, String(r.port), "mono");
      cell(tr, "").appendChild(el("span", r.sv.category_label, "pill cat cat-" + r.sv.category));
      cell(tr, r.sv.unknown ? "nicht erkannt" : r.sv.product || "–", r.sv.unknown ? "muted unrecognized" : r.sv.product ? "" : "muted");
      cell(tr, r.sv.version || "–", "mono").title = r.sv.extra || "";
      cell(tr, r.sv.name || "–");
      cell(tr, "", "bell-cell").appendChild(categoryButton(r.sv, [r.port]));
      tbody.appendChild(tr);
    }
    d.appendChild(t);
    box.appendChild(d);
  }
}

// ---- Own category rules: the pencil next to a service opens a dialog
// that assigns its software, protocol or port to a (new) category.

let categoryList = null; // GET /api/v1/admin/categories

async function loadCategories() {
  categoryList = await api("GET", "/api/v1/admin/categories");
  return categoryList;
}

const ruleKindLabel = { product: "Software enthält", service: "Dienst (Protokoll)", port: "Port" };

function categoryButton(sv, ports) {
  const b = el("button", "", "report-toggle");
  b.type = "button";
  b.innerHTML = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M14 6l4 4"/></svg>';
  const what = sv.product || sv.name || "Port " + ports[0];
  b.title = `Kategorie von „${what}“ ändern`;
  b.setAttribute("aria-label", b.title);
  b.addEventListener("click", (ev) => { ev.stopPropagation(); openCategoryDialog(sv, [...new Set(ports)]); });
  return b;
}

async function openCategoryDialog(sv, ports) {
  const dlg = $("#cat-dialog");
  const f = $("#cat-form");
  const msg = $("#cat-msg");
  msg.hidden = true;
  f.reset();
  try { await loadCategories(); } catch (e) { message("#svc-msg", "Fehler: " + e.message, true); return; }
  const sel = f.category;
  sel.replaceChildren();
  for (const c of categoryList.categories) sel.appendChild(new Option(c.label, c.id));
  sel.appendChild(new Option("Neue Kategorie …", "__new"));
  sel.value = sv.category;
  // Scope: software (if known), protocol (if known), port (if only one).
  const scopes = $("#cat-scopes");
  scopes.replaceChildren();
  const opts = [];
  if (sv.product) opts.push(["product", sv.product, `Software „${sv.product}“`, "überall, wo diese Software läuft"]);
  if (sv.name) opts.push(["service", sv.name, `Dienst „${sv.name}“`, "alle Ports mit diesem Protokoll, außer die Software hat eine eigene Regel"]);
  if (ports.length === 1) opts.push(["port", String(ports[0]), `Port ${ports[0]}`, "alles auf dieser Portnummer, auch nicht erkannte Dienste"]);
  opts.forEach(([kind, value, label, help], i) => {
    const lab = el("label", undefined, "inline");
    const rb = document.createElement("input");
    rb.type = "radio"; rb.name = "scope"; rb.value = kind; rb.dataset.value = value; rb.checked = i === 0;
    lab.append(rb, el("span", undefined));
    lab.lastChild.append(el("strong", label), el("span", help, "help"));
    scopes.appendChild(lab);
  });
  const toggleNew = () => { $("#cat-new").hidden = sel.value !== "__new"; f.label.required = sel.value === "__new"; };
  sel.onchange = toggleNew;
  toggleNew();
  dlg.showModal();
}

async function saveCategoryRule(ev) {
  ev.preventDefault();
  const f = ev.target;
  const msg = $("#cat-msg");
  const scope = f.querySelector("input[name=scope]:checked");
  if (!scope) { message(msg, "Nichts zum Zuordnen.", true); return; }
  const btn = f.querySelector("button[type=submit]");
  btn.disabled = true;
  try {
    let cat = f.category.value;
    if (cat === "__new") cat = (await api("POST", "/api/v1/admin/categories", { label: f.label.value })).id;
    await api("POST", "/api/v1/admin/category-rules", { kind: scope.value, value: scope.dataset.value, category: cat });
    $("#cat-dialog").close();
    if (currentTab === "services") await renderServices();
    if (currentTab === "admin") await renderCategoryRules();
  } catch (e) {
    message(msg, "Nicht gespeichert: " + e.message, true);
  } finally { btn.disabled = false; }
}

function setupCategoryDialog() {
  const dlg = $("#cat-dialog");
  $("#cat-form").addEventListener("submit", saveCategoryRule);
  $("#cat-cancel").addEventListener("click", () => dlg.close());
  dlg.addEventListener("click", (ev) => { if (ev.target === dlg) dlg.close(); });
  $("#cat-create-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("POST", "/api/v1/admin/categories", { label: ev.target.label.value });
      ev.target.reset();
      $("#cat-admin-msg").hidden = true;
      await renderCategoryRules();
    } catch (e) { message("#cat-admin-msg", "Fehler: " + e.message, true); }
  });
}

// Administration: all rules and own categories, with delete.
async function renderCategoryRules() {
  const list = await loadCategories();
  const tbody = $("#cat-rules");
  tbody.replaceChildren();
  for (const r of list.rules) {
    const tr = document.createElement("tr");
    cell(tr, ruleKindLabel[r.kind] || r.kind);
    cell(tr, r.value, "mono");
    cell(tr, "").appendChild(el("span", r.category_label, "pill cat cat-" + r.category));
    cell(tr, `${fmt(r.created_at)} (${r.created_by})`, "muted small");
    const del = el("button", "Löschen", "ghost small");
    del.type = "button";
    del.addEventListener("click", async () => {
      try { await api("DELETE", `/api/v1/admin/category-rules/${r.id}`); await renderCategoryRules(); }
      catch (e) { message("#cat-admin-msg", "Fehler: " + e.message, true); }
    });
    cell(tr, "").appendChild(del);
    tbody.appendChild(tr);
  }
  if (!list.rules.length) emptyRow(tbody, 5, "Noch keine eigenen Regeln – Stift ✎ neben einem Dienst auf der Seite „Dienste“.");
  const own = $("#cat-own");
  own.replaceChildren();
  for (const c of list.categories.filter((x) => !x.builtin)) {
    const tr = document.createElement("tr");
    cell(tr, c.label);
    cell(tr, c.rules === 1 ? "1 Regel" : `${c.rules} Regeln`, "muted");
    const del = el("button", "Löschen", "ghost small");
    del.type = "button";
    del.addEventListener("click", async () => {
      if (c.rules && !confirm(`Kategorie „${c.label}“ und ihre ${c.rules} Regel(n) löschen? Die Dienste fallen auf die eingebaute Zuordnung zurück.`)) return;
      try { await api("DELETE", `/api/v1/admin/categories/${encodeURIComponent(c.id)}`); await renderCategoryRules(); }
      catch (e) { message("#cat-admin-msg", "Fehler: " + e.message, true); }
    });
    cell(tr, "").appendChild(del);
    own.appendChild(tr);
  }
  if (!own.children.length) emptyRow(own, 3, "Keine eigenen Kategorien.");
}

function setupServices() {
  for (const b of $$(".seg-btn[data-group]")) {
    b.addEventListener("click", () => {
      svcGroupBy = b.dataset.group;
      for (const o of $$(".seg-btn[data-group]")) {
        o.classList.toggle("active", o === b);
        o.setAttribute("aria-pressed", String(o === b));
      }
      renderServiceTables();
    });
  }
}

// ---- network dialog (create and edit) ----

// Port presets and the defaults of a new network come from the server.
const presetLabels = {
  top100: "Top 100 – die häufigsten Ports", common: "Häufige Dienste", web: "Web-Server",
  database: "Datenbanken", tiny: "Minimal – SSH und Web", discovery: "Wie die Host-Erkennung",
};
let networkOptions = null; // { presets: name -> ports, defaults }
let networkOptionsLoad = null;

function loadNetworkOptions() {
  networkOptionsLoad ||= api("GET", "/api/v1/admin/network-options").then((o) => {
    networkOptions = { presets: Object.fromEntries(o.presets.map((p) => [p.name, p.ports])), defaults: o.defaults };
    const sel = $("#network-edit").scan_preset;
    const custom = sel.querySelector('option[value="custom"]');
    // Every server preset gets an option (known ones first, with a German
    // label), so a network using any of them never shows an empty select.
    const names = [...Object.keys(presetLabels), ...o.presets.map((p) => p.name)];
    for (const name of new Set(names)) {
      const ports = networkOptions.presets[name];
      if (ports) sel.insertBefore(new Option(`${presetLabels[name] || name} (${ports.length})`, name), custom);
    }
    const disc = networkOptions.presets.discovery || [];
    $("#discovery-ports").textContent = `${disc.length} Ports`;
    $("#discovery-ports").title = portSummary(disc);
  }).catch((e) => { networkOptionsLoad = null; throw e; });
  return networkOptionsLoad;
}

// portSummary writes ports compactly: "22, 80, 8000-8100".
function portSummary(list) {
  const out = [];
  for (let i = 0; i < list.length; i++) {
    let j = i;
    while (j + 1 < list.length && list[j + 1] === list[j] + 1) j++;
    out.push(j > i + 1 ? `${list[i]}-${list[j]}` : j === i + 1 ? `${list[i]}, ${list[j]}` : String(list[i]));
    i = j;
  }
  return out.join(", ");
}

// Number + unit pairs in the form: [field name, API key, minimum in API
// units]. The unit select is "<name>_unit" and holds the factor to the API unit.
const networkPairs = [
  ["discovery", "discovery_interval_minutes", 5], ["portscan", "portscan_interval_minutes", 15],
  ["services", "service_interval_minutes", 15],
  ["offline_critical", "offline_critical_minutes", 5], ["offline_info", "offline_info_hours", 1],
  ["offline_warn", "offline_warn_hours", 1],
];

// pairMin lets the browser check the server's minimum in the chosen unit.
function pairMin(f, [k, , min]) {
  f[k].min = String(Math.ceil(min / parseInt(f[k + "_unit"].value, 10)));
}

// setPair uses the larger unit when the value fits it evenly (1440 min -> 24 Std.).
function setPair(input, unit, value) {
  const big = parseInt(unit.options[1].value, 10);
  const useBig = value % big === 0;
  input.value = useBig ? value / big : value;
  unit.value = useBig ? String(big) : unit.options[0].value;
}

function showPresetInfo() {
  const f = $("#network-edit");
  const custom = f.scan_preset.value === "custom";
  $("#custom-ports-field").hidden = !custom;
  f.scan_ports.required = custom;
  // Only the count is shown; the list sits in a tooltip and opens on click.
  const ports = networkOptions && networkOptions.presets[f.scan_preset.value];
  $("#preset-info").hidden = custom || !ports;
  if (ports) {
    const text = portSummary(ports);
    $("#preset-count").textContent = `${ports.length} Ports – Liste anzeigen`;
    $("#preset-count").title = text;
    $("#preset-ports").textContent = text;
  }
}

let editing = null; // the network being edited, null when creating one
let networkSnapshot = ""; // form state when the dialog opened

function formState(f) {
  return JSON.stringify([...new FormData(f)]);
}

async function openNetworkDialog(n) {
  try { await loadNetworkOptions(); } catch (e) { message("#network-msg", "Fehler: " + e.message, true); return; }
  const f = $("#network-edit");
  const v = n || networkOptions.defaults;
  editing = n;
  f.reset();
  $("#network-crawler-field").hidden = !!n;
  // Disabled: left out of the form data, so a crawler list refresh while
  // editing doesn't count as a change.
  f.crawler_id.disabled = !!n;
  $("#network-title").textContent = n ? `Netz „${n.name}“ bearbeiten` : "Neues Netz";
  $("#network-edit-intro").textContent = n
    ? `Crawler: ${n.crawler_id}. Inventar und Verlauf bleiben erhalten. Änderungen gelten ab dem nächsten geplanten Scan – am Crawler ist nichts zu tun.`
    : "Nach dem Anlegen startet die erste Host-Erkennung in Kürze, danach der Portscan. Was dabei gefunden wird, gilt als Initialbestand und löst keine Meldungen aus.";
  $("#network-submit").textContent = n ? "Speichern" : "Netz anlegen";
  f.name.value = v.name || "";
  f.targets.value = v.targets.join(", ");
  f.deny.value = v.deny.join(", ");
  for (const p of networkPairs) { setPair(f[p[0]], f[p[0] + "_unit"], v[p[1]]); pairMin(f, p); }
  f.scan_preset.value = v.scan_preset;
  f.scan_ports.value = v.scan_preset === "custom" ? portSummary(v.scan_ports) : "";
  f.port_timeout_ms.value = v.port_timeout_ms || 500;
  f.reverse_dns.checked = v.reverse_dns;
  f.enabled.checked = v.enabled;
  showPresetInfo();
  for (const d of f.querySelectorAll("details")) d.open = false;
  $("#network-unsaved").hidden = true;
  $("#network-edit-msg").hidden = true;
  networkSnapshot = formState(f);
  $("#network-dialog").showModal();
  $("#network-dialog").scrollTop = 0;
}

// closeNetworkDialog asks before throwing away changes.
function closeNetworkDialog() {
  if (formState($("#network-edit")) !== networkSnapshot) {
    $("#network-unsaved").hidden = false;
    $("#network-keep").focus();
    return;
  }
  $("#network-dialog").close();
}

function setupNetworkDialog() {
  const dlg = $("#network-dialog");
  const f = $("#network-edit");
  f.addEventListener("submit", saveNetwork);
  f.scan_preset.addEventListener("change", showPresetInfo);
  for (const p of networkPairs) f[p[0] + "_unit"].addEventListener("change", () => pairMin(f, p));
  f.addEventListener("input", () => { $("#network-unsaved").hidden = true; });
  $("#network-edit-close").addEventListener("click", closeNetworkDialog);
  $("#network-cancel").addEventListener("click", closeNetworkDialog);
  $("#network-keep").addEventListener("click", () => { $("#network-unsaved").hidden = true; f.name.focus(); });
  $("#network-discard").addEventListener("click", () => dlg.close());
  // Escape and a click next to the panel close it, but never silently
  // drop what was typed.
  dlg.addEventListener("cancel", (ev) => { ev.preventDefault(); closeNetworkDialog(); });
  dlg.addEventListener("click", (ev) => { if (ev.target === dlg) closeNetworkDialog(); });
  $("#network-new").addEventListener("click", () => openNetworkDialog(null));
}

async function saveNetwork(ev) {
  ev.preventDefault();
  const f = ev.target;
  const custom = f.scan_preset.value === "custom";
  const body = {
    name: f.name.value.trim(),
    targets: list(f.targets.value),
    deny: list(f.deny.value),
    discovery_ports: editing ? editing.discovery_ports : [],
    scan_preset: custom ? "" : f.scan_preset.value,
    scan_ports: custom ? list(f.scan_ports.value) : [], // the server reads "8000-8100"
    port_timeout_ms: parseInt(f.port_timeout_ms.value, 10),
    reverse_dns: f.reverse_dns.checked,
    enabled: f.enabled.checked,
  };
  for (const [k, key] of networkPairs) body[key] = parseInt(f[k].value, 10) * parseInt(f[k + "_unit"].value, 10);
  try {
    if (editing) {
      // PUT replaces all settings, so the form sends every one of them.
      await api("PUT", `/api/v1/admin/networks/${editing.id}`, body);
      $("#network-msg").hidden = true;
    } else {
      body.crawler_id = f.crawler_id.value;
      const n = await api("POST", "/api/v1/admin/networks", body);
      message("#network-msg", `Netz „${n.name}“ angelegt. Die erste Host-Erkennung startet in Kürze, danach der Portscan.`);
    }
    $("#network-dialog").close();
    await refresh();
  } catch (e) {
    message("#network-edit-msg", "Nicht gespeichert: " + e.message, true);
  }
}

async function renderNetworks() {
  const tbody = $("#networks");
  tbody.replaceChildren();
  for (const n of networks) {
    const tr = document.createElement("tr");
    cell(tr, n.name);
    cell(tr, n.crawler_id);
    cell(tr, n.targets.join(", "), "mono");
    cell(tr, n.deny.join(", ") || "–", "mono");
    cell(tr, `${n.hosts_online} / ${n.hosts} online`);
    cell(tr, fmt(n.discovery_done_at) + ` (alle ${n.discovery_interval_minutes} Min.)`);
    cell(tr, fmt(n.portscan_done_at) + ` (alle ${every(n.portscan_interval_minutes)}, Dienste alle ${every(n.service_interval_minutes)})`);
    cell(tr, n.enabled ? "ja" : "nein");
    const td = cell(tr, "");
    const edit = el("button", "Bearbeiten", "ghost small");
    edit.type = "button";
    edit.addEventListener("click", () => openNetworkDialog(n));
    td.appendChild(edit);
    for (const [kind, text] of [["discovery", "Erkennung jetzt"], ["ports", "Portscan jetzt"]]) {
      const b = el("button", text, "ghost small");
      b.addEventListener("click", async () => {
        try {
          await api("POST", `/api/v1/admin/networks/${n.id}/scan`, { kind });
          b.textContent = "geplant ✓";
        } catch (e) { b.textContent = e.message; }
      });
      td.appendChild(b);
    }
    tbody.appendChild(tr);
  }
  if (!networks.length) emptyRow(tbody, 9, "Noch kein Netz angelegt.");
}

// ---- export tokens ----

async function renderExportTokens() {
  const tokens = await api("GET", "/api/v1/admin/export-tokens");
  const tbody = $("#export-tokens");
  tbody.replaceChildren();
  for (const t of tokens) {
    const tr = document.createElement("tr");
    cell(tr, t.name, "strong");
    cell(tr, fmt(t.created_at) + " · " + t.created_by);
    cell(tr, t.last_used_at ? fmt(t.last_used_at) : "noch nie");
    const del = el("button", "Löschen", "ghost small");
    del.type = "button";
    del.addEventListener("click", async () => {
      if (!confirm(`Lese-Token „${t.name}“ löschen? Ein Agent damit bekommt danach keinen Export mehr.`)) return;
      try {
        await api("DELETE", `/api/v1/admin/export-tokens/${t.id}`, {});
        await renderExportTokens();
      } catch (e) { message("#export-token-msg", "Fehler: " + e.message, true); }
    });
    cell(tr, "").appendChild(del);
    tbody.appendChild(tr);
  }
  if (!tokens.length) emptyRow(tbody, 4, "Noch kein Lese-Token – ohne Token geht der Export nur angemeldet im Browser.");
}

async function createExportToken(ev) {
  ev.preventDefault();
  const f = ev.target;
  try {
    const t = await api("POST", "/api/v1/admin/export-tokens", { name: f.name.value.trim() });
    const url = location.origin + "/api/v1/export.txt";
    $("#export-token-value").textContent = t.token;
    $("#export-token-curl").textContent = `curl -fsS -H 'Authorization: Bearer ${t.token}' ${url}`;
    $("#export-token-url").textContent = `${url}?token=${t.token}`;
    $("#export-token-new").hidden = false;
    $("#export-token-msg").hidden = true;
    f.reset();
    await renderExportTokens();
  } catch (e) {
    message("#export-token-msg", "Nicht erzeugt: " + e.message, true);
  }
}

function jobStatus(j) {
  if (j.expired) return ["abgelaufen", "status-expired"];
  return ({ pending: ["wartet", "status-pending"], delivered: ["beim Crawler", "status-delivered"], completed: ["fertig", "status-completed"] })[j.status] || [j.status, ""];
}

async function renderJobs() {
  const jobs = await api("GET", "/api/v1/admin/jobs?limit=100");
  const tbody = $("#jobs");
  tbody.replaceChildren();
  for (const j of jobs) {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    const [label, cls] = jobStatus(j);
    cell(tr, fmt(j.created_at));
    cell(tr, (j.kind === "discovery" ? "Erkennung" : "Portscan") + (j.network_id ? " · " + networkName(j.network_id) : ""));
    cell(tr, j.crawler_id);
    cell(tr, label, cls);
    cell(tr, j.targets.length > 3 ? `${j.targets.slice(0, 3).join(", ")} … (${j.targets.length})` : j.targets.join(", "));
    cell(tr, j.ports.length > 8 ? `${j.ports.length} Ports` : j.ports.join(", "));
    cell(tr, fmt(j.expires_at));
    tr.addEventListener("click", () => showJob(j.id));
    tbody.appendChild(tr);
  }
  if (!jobs.length) emptyRow(tbody, 7, "Noch keine Jobs.");
}

async function showJob(id) {
  const box = $("#job-detail");
  box.hidden = false;
  box.replaceChildren();
  let j;
  try { j = await api("GET", "/api/v1/admin/jobs/" + encodeURIComponent(id)); }
  catch (e) { box.textContent = "Fehler: " + e.message; return; }
  box.appendChild(el("h2", "Job " + j.id));
  if (!j.result) {
    box.appendChild(el("p", j.status === "completed" ? "Kein Ergebnis gespeichert." : "Noch kein Ergebnis – der Crawler fragt alle 60 Sekunden nach.", "hint"));
    return;
  }
  const table = document.createElement("table");
  const head = document.createElement("thead");
  const hr = document.createElement("tr");
  for (const t of ["Netz", "Host", "Offene Ports"]) hr.appendChild(el("th", t));
  head.appendChild(hr);
  table.appendChild(head);
  const tbody = document.createElement("tbody");
  for (const net of j.result.networks || []) {
    for (const [ip, host] of Object.entries(net.hosts || {})) {
      const tr = document.createElement("tr");
      cell(tr, net.network);
      cell(tr, ip + (host.hostname ? " (" + host.hostname + ")" : ""));
      cell(tr, (host.ports || []).join(", ") || "keine (Host antwortet)");
      tbody.appendChild(tr);
    }
  }
  if (!tbody.children.length) emptyRow(tbody, 3, "Kein Host hat geantwortet.");
  table.appendChild(tbody);
  box.appendChild(table);
  const details = document.createElement("details");
  details.append(el("summary", "Rohdaten (JSON)"), el("pre", JSON.stringify(j.result, null, 2)));
  box.appendChild(details);
}

// A crawler polls every 60 s; three missed polls count as offline.
function crawlerOnline(c) {
  return c.last_seen_at && Date.now() - new Date(c.last_seen_at).getTime() < 3 * 60 * 1000;
}

function crawlerState(c) {
  if (!c.enabled) return ["deaktiviert", "status-expired"];
  if (c.reinstall_required) return ["Neuinstallation nötig", "status-pending"];
  if (crawlerOnline(c)) return ["online", "status-completed"];
  return [c.last_seen_at ? "offline" : "noch nie verbunden", "status-expired"];
}

function renderCrawlers(crawlers) {
  const tbody = $("#crawlers");
  tbody.replaceChildren();
  for (const c of crawlers) {
    const tr = document.createElement("tr");
    cell(tr, c.id, "strong");
    const [state, stateCls] = crawlerState(c);
    cell(tr, "").appendChild(el("span", state, "pill " + stateCls));
    cell(tr, "").appendChild(crawlerVersion(c));
    cell(tr, c.allow.join(", "), "mono");
    cell(tr, String(c.max_hosts));
    cell(tr, fmt(c.last_seen_at));
    const td = cell(tr, "");
    if (installer && c.enabled) {
      const b = el("button", "Installationsbefehl", "ghost small");
      b.type = "button";
      b.addEventListener("click", () => {
        if (c.last_seen_at && !confirm(`Ein neuer Installationsbefehl ersetzt beim Ausführen das Secret von „${c.id}“. Ein bereits installierter Crawler mit dem alten Secret funktioniert danach nicht mehr. Fortfahren?`)) return;
        showInstall(c.id, true);
      });
      td.appendChild(b);
    }
    if (installer && c.enabled) {
      const e = el("button", "Freigabe ändern", "ghost small");
      e.type = "button";
      e.addEventListener("click", () => showEdit(c));
      td.appendChild(e);
    }
    const t = el("button", c.enabled ? "Deaktivieren" : "Aktivieren", "ghost small");
    t.type = "button";
    t.addEventListener("click", async () => {
      if (c.enabled && !confirm(`Crawler „${c.id}“ deaktivieren? Er bekommt keine Jobs mehr, seine Ergebnisse werden abgelehnt.`)) return;
      try {
        await api("PUT", `/api/v1/admin/crawlers/${encodeURIComponent(c.id)}`, { enabled: !c.enabled });
        await refresh();
      } catch (e) {
        alert("Nicht möglich: " + e.message);
      }
    });
    td.appendChild(t);
    tbody.appendChild(tr);
  }
  if (!crawlers.length) emptyRow(tbody, 7, "Noch kein Crawler angelegt.");
}

// showInstall creates a one-time install command and shows it.
async function showInstall(id, reverseDNS) {
  const box = $("#install-box");
  box.replaceChildren();
  box.hidden = false;
  try {
    const v = await api("POST", `/api/v1/admin/crawlers/${encodeURIComponent(id)}/enroll`, { reverse_dns: reverseDNS });
    box.className = "install";
    const pre = el("pre", v.command);
    const copy = el("button", "Kopieren", "small");
    copy.type = "button";
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(v.command);
        copy.textContent = "Kopiert";
      } catch {
        // No clipboard API on plain http: select the text instead.
        const range = document.createRange();
        range.selectNodeContents(pre);
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        copy.textContent = "Markiert – mit Strg+C kopieren";
      }
    });
    const review = document.createElement("details");
    review.append(el("summary", "Skript erst ansehen, dann ausführen"), el("pre", v.download_command));
    const pin = v.tls_pin ? `-k --pinnedpubkey '${v.tls_pin}' ` : "";
    const remove = document.createElement("details");
    remove.append(
      el("summary", "Alte Installation entfernen"),
      el("p", "Auf demselben Rechner ersetzt der Befehl oben die alte Installation automatisch. Lief der Crawler bisher auf einem anderen Rechner, dort aufräumen mit:", "hint"),
      el("pre", `curl -fsS ${pin}'${v.server_url}/install/uninstall' | sudo sh`),
      el("p", "Ein alter Crawler, dessen Secret ersetzt wurde, beendet sich nach etwa drei Minuten auch von selbst.", "hint"));
    box.append(
      el("h3", `Crawler „${v.crawler_id}“ installieren`),
      el("p", "Auf dem Crawler-Rechner (Debian/Ubuntu/Raspberry Pi OS mit systemd, amd64 oder arm64) als Benutzer mit sudo ausführen:"),
      pre, copy, review, remove,
      el("p", `Gilt einmal, bis ${fmt(v.expires_at)}. Das Ausführen ersetzt das Secret des Crawlers.` +
        (v.tls_pin ? " Der Befehl prüft den Schlüssel des Servers (selbstsigniertes Zertifikat)." : ""), "hint"),
    );
    box.scrollIntoView({ block: "nearest" });
  } catch (e) {
    box.className = "error";
    box.textContent = "Installationsbefehl nicht möglich: " + e.message;
  }
}

// renderNotify shows the notification settings. full=false (periodic
// refresh) only updates the status line, so typing is not interrupted.
async function renderNotify(full) {
  const v = await api("GET", "/api/v1/admin/notifications");
  const st = $("#notify-status");
  if (!v.discord_configured) st.textContent = "Noch kein Webhook eingerichtet.";
  else {
    let t = `Webhook: ${v.discord_hint} · ${v.enabled ? "aktiv" : "pausiert"}`;
    if (v.last_sent_at) t += ` · zuletzt gesendet ${fmt(v.last_sent_at)}`;
    st.textContent = t;
  }
  if (v.last_error) {
    const e = el("span", ` · Fehler: ${v.last_error}`, "error");
    st.appendChild(e);
  }
  $("#notify-clear").hidden = !v.discord_configured;
  if (!full) return;
  const f = $("#notify-form");
  f.discord_url.value = "";
  f.discord_url.placeholder = v.discord_configured ? "gespeichert – leer lassen, um sie zu behalten" : "https://discord.com/api/webhooks/…";
  f.min_severity.value = v.min_severity;
  f.enabled.checked = v.enabled;
}

// showEdit opens the release editor for a crawler.
function showEdit(c) {
  $("#install-box").hidden = true;
  const box = $("#edit-box");
  $("#edit-id").textContent = c.id;
  const f = $("#edit-form");
  f.dataset.id = c.id;
  f.allow.value = c.allow.join(", ");
  f.max_hosts.value = c.max_hosts;
  $("#edit-msg").hidden = true;
  box.hidden = false;
  box.scrollIntoView({ block: "nearest" });
}

// renderPublicURL shows the server address card when crawlers cannot be
// installed yet, suggesting the address this page was opened with.
async function renderPublicURL() {
  const v = await api("GET", "/api/v1/admin/settings/public-url");
  const card = $("#public-url-card");
  const f = $("#public-url-form");
  if (v.source === "env") { card.hidden = true; return; }
  card.hidden = false;
  if (v.public_url) {
    $("#public-url-text").textContent = `Crawler erreichen den Server unter ${v.public_url}. Nur ändern, wenn sich die Adresse des Servers ändert.`;
    if (document.activeElement !== f.public_url) f.public_url.value = v.public_url;
  } else {
    $("#public-url-text").textContent = "Damit es einen Installationsbefehl gibt, muss der Server wissen, unter welcher Adresse die Crawler ihn erreichen. Vorschlag: die Adresse, unter der diese Seite gerade geöffnet ist.";
    if (!f.public_url.value) f.public_url.value = location.origin;
  }
}

async function renderAudit() {
  const audit = await api("GET", "/api/v1/admin/audit?limit=100");
  const tbody = $("#audit");
  tbody.replaceChildren();
  for (const e of audit) {
    const tr = document.createElement("tr");
    cell(tr, fmt(e.at));
    cell(tr, e.actor);
    cell(tr, e.action);
    cell(tr, e.details !== null ? JSON.stringify(e.details) : "", "mono small");
    tbody.appendChild(tr);
  }
}

// ---- forms ----

document.addEventListener("DOMContentLoaded", async () => {
  for (const b of $$(".tab")) b.addEventListener("click", () => selectTab(b.dataset.tab));
  setupQuietDialog();
  setupCategoryDialog();
  setupNetworkDialog();
  $("#export-token-form").addEventListener("submit", createExportToken);
  $("#theme-switch").addEventListener("click", () => {
    const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applyTheme(theme);
    try { localStorage.setItem("netcrawl-theme", theme); } catch { /* not remembered */ }
  });
  applyTheme(document.documentElement.dataset.theme || "dark");
  for (const b of $$("[data-goto]")) b.addEventListener("click", () => selectTab(b.dataset.goto));
  $("#ov-discover").addEventListener("click", (ev) => scanAll("discovery", ev.currentTarget));
  $("#ov-portscan").addEventListener("click", (ev) => scanAll("ports", ev.currentTarget));
  $("#ev-network").addEventListener("change", renderEvents);
  $("#ev-baseline").addEventListener("change", renderEvents);
  $("#host-network").addEventListener("change", renderHosts);
  $("#svc-network").addEventListener("change", renderServices);
  $("#svc-filter").addEventListener("input", renderServiceTables);
  setupServices();
  $("#refresh").addEventListener("click", refresh);

  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    $("#login-error").hidden = true;
    try {
      const me = await api("POST", "/api/v1/admin/login", { username: f.get("username"), password: f.get("password") });
      ev.target.reset();
      installer = !!me.installer;
      showVersion(me.version);
      await showApp(me.username);
    } catch (e) {
      $("#login-error").textContent = e.status === 429 ? "Zu viele Fehlversuche, bitte später erneut versuchen." : "Benutzer oder Passwort falsch.";
      $("#login-error").hidden = false;
    }
  });

  $("#logout").addEventListener("click", async () => {
    try { await api("POST", "/api/v1/admin/logout"); } catch {}
    showLogin();
  });

  $("#job-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    try {
      const j = await api("POST", "/api/v1/admin/jobs", {
        crawler_id: f.get("crawler_id"),
        targets: list(f.get("target")),
        ports: list(f.get("ports")).map((p) => parseInt(p, 10)).filter((p) => !Number.isNaN(p)),
        ttl_seconds: parseInt(f.get("ttl"), 10) * 60,
      });
      message("#job-msg", "Job angelegt. Der Crawler holt ihn beim nächsten Abfragen ab (alle 60 s).");
      await refresh();
      showJob(j.id);
    } catch (e) {
      message("#job-msg", "Abgelehnt: " + e.message, true);
    }
  });

  $("#notify-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    try {
      await api("PUT", "/api/v1/admin/notifications", {
        discord_url: f.discord_url.value.trim(), min_severity: f.min_severity.value, enabled: f.enabled.checked,
      });
      message("#notify-msg", "Gespeichert. Gemeldet werden Änderungen ab jetzt.");
      await renderNotify(true);
    } catch (e) {
      message("#notify-msg", "Nicht gespeichert: " + e.message, true);
    }
  });
  $("#notify-test").addEventListener("click", async () => {
    try {
      await api("POST", "/api/v1/admin/notifications/test", {});
      message("#notify-msg", "Testnachricht gesendet – bitte im Discord-Kanal nachsehen.");
    } catch (e) {
      message("#notify-msg", "Test fehlgeschlagen: " + e.message, true);
    }
    await renderNotify(false);
  });
  $("#notify-clear").addEventListener("click", async () => {
    if (!confirm("Webhook entfernen? Benachrichtigungen werden damit abgeschaltet.")) return;
    try {
      const f = $("#notify-form");
      await api("PUT", "/api/v1/admin/notifications", { clear_discord_url: true, min_severity: f.min_severity.value, enabled: false });
      message("#notify-msg", "Webhook entfernt.");
      await renderNotify(true);
    } catch (e) {
      message("#notify-msg", "Nicht möglich: " + e.message, true);
    }
  });

  $("#public-url-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("PUT", "/api/v1/admin/settings/public-url", { public_url: ev.target.public_url.value.trim() });
      installer = true;
      message("#public-url-msg", "Gespeichert. Installationsbefehle verwenden jetzt diese Adresse.");
      await refresh();
    } catch (e) {
      message("#public-url-msg", "Nicht gespeichert: " + e.message, true);
    }
  });
  $("#edit-cancel").addEventListener("click", () => { $("#edit-box").hidden = true; });
  $("#edit-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const id = f.dataset.id;
    if (!confirm(`Freigabe von „${id}“ ändern? Der Crawler muss danach neu installiert werden; bis dahin bleibt seine alte Freigabe aktiv.`)) return;
    try {
      await api("PUT", `/api/v1/admin/crawlers/${encodeURIComponent(id)}`, {
        allow: list(f.allow.value), max_hosts: parseInt(f.max_hosts.value, 10),
      });
      $("#edit-box").hidden = true;
      await refresh();
      await showInstall(id, f.reverse_dns.checked);
    } catch (e) {
      message("#edit-msg", "Abgelehnt: " + e.message, true);
    }
  });

  $("#crawler-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const box = $("#crawler-msg");
    box.replaceChildren();
    box.hidden = false;
    try {
      const c = await api("POST", "/api/v1/admin/crawlers", {
        id: f.get("id"), allow: list(f.get("allow")), max_hosts: parseInt(f.get("max_hosts"), 10),
      });
      if (installer) {
        box.hidden = true;
        await showInstall(c.id, f.get("reverse_dns") === "on");
      } else {
        box.className = "ok";
        box.append(
          el("p", `Crawler „${c.id}“ angelegt. Der Server hat keine --public-url, deshalb gibt es keinen Installationsbefehl. Secret für die manuelle Einrichtung (wird nur jetzt angezeigt, in agent.secret mit Rechten 600):`),
          el("pre", c.secret));
      }
      ev.target.reset();
      await refresh();
    } catch (e) {
      box.className = "error";
      box.textContent = "Abgelehnt: " + e.message;
    }
  });

  try {
    const me = await api("GET", "/api/v1/admin/me");
    installer = !!me.installer;
    showVersion(me.version);
    await showApp(me.username);
  } catch {
    showLogin();
  }
  setInterval(() => { if (!$("#app-view").hidden) refresh(); }, 20000);
});
