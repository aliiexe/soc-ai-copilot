"use strict";

const byId = (id) => document.getElementById(id);
const sourcePicker = byId("source-picker");
const sourceToggle = byId("source-toggle");
const sourceOptions = byId("source-options");
const onlyLinksButton = byId("only-links");
const start = byId("start");
const stop = byId("stop");
const pause = byId("pause");
const logs = byId("logs");
const caseList = byId("case-list");
const caseDetail = byId("case-detail");
const formatter = new Intl.NumberFormat("fr-FR");
const activePhases = new Set(["reading", "listening", "waiting"]);
const phaseLabels = {
  idle: ["En attente", "neutral"],
  reading: ["Capture historique", "active"],
  listening: ["Suivi en direct", "active"],
  waiting: ["Collecteur en attente", "warn"],
  complete: ["Analyse terminée", "neutral"],
  stopped: ["Lecture arrêtée", "neutral"],
  error: ["Source indisponible", "error"],
};
const evidenceLabels = {
  lsass_access: "Accès à LSASS",
  service_installation: "Trace du même service",
  related_network_logon: "Même identifiant de session",
  related_process_network: "Connexion du même processus",
  related_process: "GUID de processus commun",
};
const networkLabels = {
  process_network: "Connexion du processus observée dans Sysmon. Le GUID est commun au dossier.",
  network_logon: "Session réseau reliée par identifiant. Le trafic du service reste à établir.",
  uncorrelated: "Des connexions Sysmon existent pour cet hôte. Aucune ne correspond aux critères du dossier.",
  no_telemetry: "Aucune trace Sysmon de connexion reçue pour cet hôte dans la fenêtre conservée. L’état du réseau reste indéterminé.",
};

let state;
let connected = false;
let commandPending = false;
let frozenRows = null;
let selectedCase;
let selectedEvent;
let lastGraph = "";
let tree;
let lastSources = "";
let selectedSource;
let lastActivity = "";

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function shortTime(iso) {
  return iso ? iso.slice(11, 23).replace("+00:00", "") : "—";
}

function appendEmpty(container, message) {
  if (container.firstElementChild?.className === "empty" && container.childElementCount === 1) {
    container.firstElementChild.textContent = message;
  } else {
    container.replaceChildren(element("div", "empty", message));
  }
}

function syncList(container, items, key, build, update) {
  const oldNodes = new Map(Array.from(container.children, (node) => [node.dataset.key, node]));
  items.forEach((item, index) => {
    const id = key(item);
    const old = oldNodes.get(id);
    const node = old || build(item);
    if (!old) {
      node.dataset.key = id;
      node.classList.add("new");
    }
    update(node, item);
    if (container.children[index] !== node) container.insertBefore(node, container.children[index] || null);
    oldNodes.delete(id);
  });
  oldNodes.forEach((node) => node.remove());
}

function valueState() {
  if (selectedSource === "live") return { mode: "live" };
  return { mode: "archive", source: selectedSource === "all" ? selectedSource : Number(selectedSource) };
}

function closeSources(restoreFocus = false) {
  if (sourceOptions.hidden) return;
  sourceOptions.hidden = true;
  sourceToggle.setAttribute("aria-expanded", "false");
  if (restoreFocus) sourceToggle.focus();
}

function selectSource(option) {
  selectedSource = option?.dataset.key;
  byId("source-name").textContent = option?.firstElementChild.textContent || "Aucune source";
  for (const button of sourceOptions.children) {
    button.setAttribute("aria-pressed", String(button === option));
  }
}

function openSources() {
  sourceOptions.hidden = false;
  sourceToggle.setAttribute("aria-expanded", "true");
  (sourceOptions.querySelector('[aria-pressed="true"]') || sourceOptions.firstElementChild)?.focus();
}

function updateButtons() {
  const working = activePhases.has(state?.phase);
  sourceToggle.disabled = working || commandPending || !connected || !sourceOptions.childElementCount;
  if (sourceToggle.disabled) closeSources();
  start.disabled = working || commandPending || !connected || selectedSource === undefined;
  start.hidden = working;
  byId("start-label").textContent = selectedSource === "live" ? "Suivre" : "Analyser";
  stop.disabled = commandPending || !connected;
  stop.hidden = !working;
  pause.disabled = !frozenRows && !(state?.events.length);
}

function archiveLabel(filename) {
  const known = {
    "empire_mimikatz_logonpasswords.zip": "Capture Mimikatz",
    "empire_psexec_dcerpc_tcp_svcctl.zip": "Capture PsExec",
  };
  return known[filename] || filename;
}

function makeSource(key, label, detail) {
  const button = element("button", "source-option");
  button.type = "button";
  button.dataset.key = key;
  button.append(element("span", "", label), element("small", "", detail));
  button.addEventListener("click", () => {
    selectSource(button);
    closeSources(true);
    updateButtons();
  });
  return button;
}

function syncSources(configuration) {
  const serialized = JSON.stringify(configuration);
  if (serialized === lastSources) return;
  lastSources = serialized;
  closeSources(true);
  const options = [];
  if (configuration.archives.length > 1) {
    options.push(makeSource("all", "Toutes les captures", configuration.archives.length + " archives"));
  }
  for (const capture of configuration.archives) {
    const label = archiveLabel(capture.name);
    options.push(makeSource(String(capture.id), label, label === capture.name ? "Archive" : capture.name));
  }
  if (configuration.live_source) {
    options.push(makeSource("live", "Collecteur en direct", configuration.live_source));
  }
  sourceOptions.replaceChildren(...options);
  selectSource(options.find((option) => option.dataset.key === selectedSource)
    || (state.mode === "live" ? options.find((option) => option.dataset.key === "live") : options[0]));
  const catalog = byId("catalog");
  catalog.dataset.available = String(configuration.catalog.available);
  catalog.textContent = configuration.catalog.available
    ? "ATT&CK " + (configuration.catalog.version || "local")
    : "ATT&CK indisponible";
}

function currentCase() {
  return state?.cases.find((item) => item.anchor_ref === selectedCase);
}

function chooseEvent(item) {
  selectedEvent = item;
  drawDetail();
  drawLogs();
  drawCase();
}

function drawDetail() {
  const box = byId("log-detail");
  box.hidden = !selectedEvent;
  if (!selectedEvent) return;
  const details = element("dl");
  for (const [label, value] of [
    ["Référence source", selectedEvent.evidence_ref],
    ["Hôte", selectedEvent.hostname || "Indisponible"],
    [selectedEvent.time_source, selectedEvent.time || "Indisponible"],
    ...(selectedEvent.link_time
      ? [["Heure utilisée dans le dossier · " + selectedEvent.link_time_source, selectedEvent.link_time]]
      : []),
    ["Réception par la console", selectedEvent.received_at || "Indisponible"],
    ["Canal", selectedEvent.channel || "Indisponible"],
  ]) {
    details.append(element("dt", "", label));
    const definition = element("dd");
    definition.append(element("code", "", value));
    details.append(definition);
  }
  box.replaceChildren(details);
}

function logRow(item) {
  const row = element("tr");
  const title = element("td");
  const button = element("button", "", item.summary);
  button.type = "button";
  button.addEventListener("click", () => chooseEvent(row.event));
  title.append(button);
  const time = element("td", "", item.time?.slice(11, 19) || "—");
  time.title = item.time || item.time_source;
  const host = element("td", "", item.hostname?.split(".")[0] || "—");
  host.title = item.hostname || "";
  row.append(time, element("td", "", item.event_id), title, host);
  return row;
}

function drawLogs() {
  if (!state) return;
  const cases = currentCase();
  const members = cases?.members || [];
  const links = new Set(members.map((item) => item.evidence_ref));
  const term = byId("filter").value.trim().toLocaleLowerCase("fr");
  const onlyLinks = onlyLinksButton.getAttribute("aria-pressed") === "true";
  const recent = frozenRows || state.events;
  const rows = onlyLinks ? members : recent;
  const filtered = rows.filter((item) =>
    [item.hostname, item.event_id, item.summary, item.evidence_ref, item.channel]
      .some((value) => String(value || "").toLocaleLowerCase("fr").includes(term)));
  const scroll = byId("log-scroll");
  const wasAtTop = scroll.scrollTop <= 2;
  const previousScrollHeight = scroll.scrollHeight;
  syncList(logs, filtered, (item) => item.evidence_ref, logRow, (row, item) => {
    row.event = item;
    row.dataset.linked = String(links.has(item.evidence_ref));
    row.dataset.selected = String(selectedEvent?.evidence_ref === item.evidence_ref);
    row.querySelector("button").setAttribute("aria-pressed", row.dataset.selected);
  });
  if (wasAtTop) scroll.scrollTop = 0;
  else if (!term && !onlyLinks && scroll.scrollHeight > previousScrollHeight) {
    scroll.scrollTop += scroll.scrollHeight - previousScrollHeight;
  }
  byId("log-empty").hidden = Boolean(filtered.length);
  byId("log-empty").textContent = rows.length ? "Aucune ligne ne correspond au filtre."
    : onlyLinks ? "Sélectionnez un dossier pour afficher ses preuves."
    : activePhases.has(state.phase) ? "En attente de lignes exploitables." : "Aucun journal à afficher.";
  const footer = byId("stream-footer");
  footer.textContent = filtered.length
    ? formatter.format(filtered.length) + " lignes affichées" + (frozenRows && !onlyLinks ? " · affichage figé" : "")
    : "";
}

function chooseCase(item) {
  selectedCase = item.anchor_ref;
  selectedEvent = null;
  drawCases();
  drawCase();
  drawLogs();
  drawDetail();
}

function drawCases() {
  if (!state.cases.length) {
    appendEmpty(caseList, state.counts.events ? "Aucun dossier détecté"
      : "Aucun dossier");
    return;
  }
  syncList(caseList, state.cases, (item) => item.anchor_ref, () => {
    const button = element("button", "case-button");
    button.type = "button";
    const description = element("span");
    description.append(element("span", "case-title"), element("span", "case-host"));
    button.append(element("span", "priority"), description);
    button.addEventListener("click", () => {
      const item = state.cases.find((entry) => entry.anchor_ref === button.dataset.key);
      if (item) chooseCase(item);
    });
    return button;
  }, (button, item) => {
    button.setAttribute("aria-pressed", String(item.anchor_ref === selectedCase));
    const priority = button.querySelector(".priority");
    priority.classList.toggle("high", item.priority === "HIGH");
    priority.textContent = item.priority;
    button.querySelector(".case-title").textContent = item.service_name || (item.rule_id === "R001-LSASS-READ" ? "Accès à LSASS" : item.observation);
    button.querySelector(".case-host").textContent = item.hostname || "Hôte non renseigné";
  });
}

const branchTypes = [
  { key: "service", title: "Service", rule: "Même installation", kinds: ["service_installation"] },
  { key: "process", title: "Processus", rule: "Même GUID", kinds: ["related_process"] },
  { key: "network", title: "Réseau", rule: "", kinds: ["related_process_network", "related_network_logon"] },
];

function traceButton(anchor) {
  const button = element("button", anchor ? "trace origin" : "trace");
  button.type = "button";
  button.append(element("b"), element("span"), element("small"));
  button.addEventListener("click", () => chooseEvent(button.event));
  return button;
}

function updateTrace(button, item, anchor = false) {
  button.event = item;
  button.dataset.ref = item.evidence_ref;
  button.children[0].textContent = anchor ? "Trace de départ" : evidenceLabels[item.kind];
  button.children[1].textContent = item.summary;
  const line = item.evidence_ref.match(/:(\d+)$/)?.[1];
  const channel = item.channel?.split("-").at(-1);
  button.children[2].textContent = line
    ? [channel, "ligne " + line].filter(Boolean).join(" / ")
    : item.evidence_ref;
}

function svgElement(tag) {
  return document.createElementNS("http://www.w3.org/2000/svg", tag);
}

function createTree(key) {
  const heading = element("h3", "case-heading");
  const reason = element("p", "case-reason");
  const intro = element("div", "case-intro");
  intro.append(heading, reason);

  const canvas = element("div", "tree-canvas");
  const map = element("div", "trace-map");
  const paths = svgElement("svg");
  paths.classList.add("tree-paths");
  paths.setAttribute("aria-hidden", "true");
  const root = traceButton(true);
  const branches = element("div", "tree-branches");
  map.append(paths, root, branches);
  canvas.append(map);

  const findings = element("div", "findings");
  caseDetail.replaceChildren(intro, canvas, findings);
  const next = { key, heading, reason, map, paths, root, branches, findings, edges: new Map() };
  next.observer = new ResizeObserver(() => drawEdges(next));
  next.observer.observe(map);
  return next;
}

function buildBranch(type) {
  const section = element("section", "tree-branch");
  section.dataset.type = type.key;
  const family = element("div", "tree-family");
  family.append(element("h4", "", type.title), element("p"), element("span", "family-count"));
  section.append(family, element("div", "tree-leaves"));
  return section;
}

function updateBranch(section, branch) {
  const family = section.children[0];
  family.children[1].textContent = branch.rule;
  family.children[2].textContent = formatter.format(branch.members.length) + " "
    + (branch.members.length === 1 ? "trace affichée" : "traces affichées");
  syncList(section.children[1], branch.members, (item) => item.evidence_ref,
    () => traceButton(false), (button, item) => updateTrace(button, item));
}

function drawEdges(current) {
  if (tree !== current) return;
  const { map, paths, root, edges, branches } = current;
  const bounds = map.getBoundingClientRect();
  const vertical = getComputedStyle(map).getPropertyValue("--tree-layout").trim() === "vertical";
  const unused = new Set(edges.keys());

  function connect(key, from, to, selected, rail) {
    const a = from.getBoundingClientRect();
    const b = to.getBoundingClientRect();
    const x1 = (vertical ? a.left + 12 : a.right) - bounds.left;
    const y1 = (vertical ? a.bottom : a.top + a.height / 2) - bounds.top;
    const x2 = b.left - bounds.left;
    const y2 = b.top + b.height / 2 - bounds.top;
    const mid = (x1 + x2) / 2;
    const d = vertical
      ? `M ${x1} ${y1} H ${rail} V ${y2} H ${x2}`
      : `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`;
    let group = edges.get(key);
    if (!group) {
      group = svgElement("g");
      for (const layer of ["wire", "signal"]) {
        const path = svgElement("path");
        path.classList.add(layer);
        path.setAttribute("pathLength", "1");
        group.append(path);
      }
      paths.append(group);
      edges.set(key, group);
    }
    unused.delete(key);
    group.classList.toggle("selected", selected);
    for (const path of group.children) path.setAttribute("d", d);
  }

  for (const branch of branches.querySelectorAll(".tree-branch")) {
    const family = branch.firstElementChild;
    const leaves = branch.lastElementChild;
    const type = branch.dataset.type;
    const selected = Array.from(leaves.children).some((leaf) => leaf.dataset.ref === selectedEvent?.evidence_ref);
    family.classList.toggle("selected", selected);
    connect("family:" + type, root, family, selected, root.offsetLeft - 9);
    for (const leaf of leaves.children) {
      connect(leaf.dataset.ref, family, leaf, leaf.dataset.ref === selectedEvent?.evidence_ref,
        family.offsetLeft + 12);
    }
  }
  for (const key of unused) {
    edges.get(key).remove();
    edges.delete(key);
  }
}

function addFinding(list, title, description, candidate) {
  const block = element("div", "finding");
  block.append(element("h3", "", title));
  const detail = element("p", "", description);
  if (candidate) {
    const link = element("a", "", candidate.id + " · " + candidate.name);
    link.href = candidate.url;
    link.target = "_blank";
    link.rel = "noopener";
    detail.prepend(link, " — ");
  }
  block.append(detail);
  list.append(block);
}

function drawFindings(findings, item) {
  findings.replaceChildren();
  const network = networkLabels[item.network_status];
  addFinding(findings, "Réseau", item.network_count ? formatter.format(item.network_count) + " · " + network : network);
  for (const candidate of item.attack_candidates) {
    addFinding(findings, "Technique candidate", candidate.rationale, candidate);
  }
  if (!item.attack_candidates.length) {
    const messages = {
      unavailable: "Le catalogue local n’est pas chargé.",
      authorized_activity: "Une autorisation a été renseignée pour cette preuve.",
      no_match: "Les traces prises en charge ne donnent aucune correspondance.",
    };
    addFinding(findings, "MITRE ATT&CK", messages[item.attack_status]);
  }
  addFinding(findings, "À vérifier",
    item.rule_id === "R001-LSASS-READ"
      ? "Lecture effective de la mémoire, extraction éventuelle et interprétation par l’analyste."
      : "Démarrage du service, autorisation du changement et interprétation par l’analyste.");
}

function drawCase() {
  const item = currentCase();
  const count = byId("tree-count");
  if (!item) {
    tree?.observer.disconnect();
    tree = null;
    count.textContent = "";
    appendEmpty(caseDetail, activePhases.has(state?.phase)
      ? "Aucun dossier détecté pour le moment."
      : "L’arbre apparaît dès qu’une règle déclenche un dossier.");
    lastGraph = "";
    return;
  }
  const key = state.run + ":" + item.anchor_ref;
  if (tree?.key !== key) {
    tree?.observer.disconnect();
    tree = createTree(key);
    lastGraph = "";
  }
  const graph = JSON.stringify(item);
  if (graph !== lastGraph) {
    lastGraph = graph;
    tree.heading.textContent = item.service_name ? "Installation du service " + item.service_name : item.observation;
    tree.reason.textContent = item.priority_reason;
    const anchor = item.members.find((member) => member.evidence_ref === item.anchor_ref);
    updateTrace(tree.root, anchor, true);
    const linked = item.members.filter((member) => member.evidence_ref !== item.anchor_ref);
    const branches = branchTypes.map((type) => {
      const members = linked.filter((member) => type.kinds.includes(member.kind));
      const rule = type.key === "network"
        ? members.some((member) => member.kind === "related_network_logon") ? "Même session" : "Même GUID"
        : type.rule;
      return { ...type, members, rule };
    }).filter((branch) => branch.members.length);
    if (branches.length) syncList(tree.branches, branches, (branch) => branch.key, buildBranch, updateBranch);
    if (!branches.length) appendEmpty(tree.branches, "Aucune autre preuve rapprochée pour le moment.");
    count.textContent = linked.length
      ? formatter.format(linked.length) + (linked.length === 1 ? " lien affiché" : " liens affichés")
      : "Trace isolée";
    drawFindings(tree.findings, item);
    if (item.related_process_count > linked.length) {
      addFinding(tree.findings, "Fenêtre de corrélation",
        formatter.format(item.related_process_count) + " traces du processus rapprochées. L’arbre affiche un extrait.");
    }
  }
  caseDetail.querySelectorAll("[data-ref]").forEach((node) =>
    node.setAttribute("aria-pressed", String(node.dataset.ref === selectedEvent?.evidence_ref)));
  drawEdges(tree);
}

function drawActivity() {
  const changes = JSON.stringify(state.steps);
  if (changes === lastActivity) return;
  lastActivity = changes;
  const entries = state.steps.map((step) => element("li", "", shortTime(step.time) + " UTC · " + step.text));
  byId("activity-list").replaceChildren(...(entries.length ? entries : [element("li", "", "Aucune étape enregistrée.")]));
}

function drawState(next) {
  const oldCase = currentCase();
  if (state?.run !== next.run) {
    selectedCase = selectedEvent = frozenRows = null;
    lastGraph = "";
    pause.setAttribute("aria-pressed", "false");
    pause.textContent = "Pause";
  }
  state = next;
  if (!currentCase()) {
    const replacement = state.cases.find((item) =>
      item.members.some((proof) => proof.evidence_ref === oldCase?.anchor_ref));
    selectedCase = replacement?.anchor_ref || state.cases[0]?.anchor_ref;
  }
  syncSources(state.configuration);
  const [status, tone] = phaseLabels[state.phase];
  const run = byId("run-status");
  if (run.dataset.tone !== tone || run.lastChild.textContent.trim() !== status) {
    run.dataset.tone = tone;
    run.lastChild.textContent = " " + status;
  }
  const phase = state.phase;
  const showMessage = phase === "waiting" || phase === "error";
  byId("run-message").textContent = showMessage ? state.message
    : state.source ? archiveLabel(state.source) : "Choisissez une source.";
  const description = state.mode === "archive" ? "Archives"
    : state.mode === "live" ? "Collecteur" : "Aucune source active";
  byId("stream-description").textContent = description
    + (state.last_input ? " / Réception " + shortTime(state.last_input).slice(0, 8) + " UTC" : "");
  for (const [metric, count] of Object.entries(state.counts)) byId("count-" + metric).textContent = formatter.format(count);
  drawActivity();
  drawCases();
  drawCase();
  drawLogs();
  drawDetail();
  updateButtons();
}

function connectionStatus(up) {
  connected = up;
  const status = byId("connection");
  status.dataset.tone = up ? "up" : "down";
  status.lastChild.textContent = up ? " Flux local connecté" : " Flux local interrompu";
  updateButtons();
}

async function post(path, data) {
  commandPending = true;
  const error = byId("run-error");
  error.hidden = true;
  updateButtons();
  try {
    const response = await fetch(path, {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data),
    });
    if (!response.ok) {
      const payload = await response.json();
      throw new Error(payload.error || "Commande refusée.");
    }
  } catch (failure) {
    error.textContent = failure.message;
    error.hidden = false;
  } finally {
    commandPending = false;
    updateButtons();
  }
}

start.addEventListener("click", () => post("/api/run", valueState()));
stop.addEventListener("click", () => post("/api/stop", {}));
sourceToggle.addEventListener("click", () => sourceOptions.hidden ? openSources() : closeSources());
sourcePicker.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !sourceOptions.hidden) {
    event.preventDefault();
    closeSources(true);
    return;
  }
  const directions = { ArrowUp: -1, ArrowDown: 1 };
  if (!(event.key in directions)) return;
  event.preventDefault();
  if (sourceOptions.hidden) {
    openSources();
    return;
  }
  const options = Array.from(sourceOptions.children);
  const index = options.indexOf(document.activeElement);
  options[(index + directions[event.key] + options.length) % options.length]?.focus();
});
sourcePicker.addEventListener("focusout", (event) => {
  if (!sourcePicker.contains(event.relatedTarget)) closeSources();
});
document.addEventListener("pointerdown", (event) => {
  if (!sourcePicker.contains(event.target)) closeSources();
});
byId("filter").addEventListener("input", drawLogs);
onlyLinksButton.addEventListener("click", () => {
  const pressed = onlyLinksButton.getAttribute("aria-pressed") === "true";
  onlyLinksButton.setAttribute("aria-pressed", String(!pressed));
  drawLogs();
});
pause.addEventListener("click", () => {
  frozenRows = frozenRows ? null : state.events;
  pause.setAttribute("aria-pressed", String(Boolean(frozenRows)));
  pause.textContent = frozenRows ? "Reprendre" : "Pause";
  drawLogs();
});
const stream = new EventSource("/api/stream");
stream.onopen = () => connectionStatus(true);
stream.onerror = () => connectionStatus(false);
stream.onmessage = (message) => drawState(JSON.parse(message.data));
