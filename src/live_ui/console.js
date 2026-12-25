"use strict";

const byId = (id) => document.getElementById(id);
const source = byId("source");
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
let lastSources = "";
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
  if (source.value === "live") return { mode: "live" };
  if (source.value === "all") return { mode: "archive", source: "all" };
  return { mode: "archive", source: Number(source.value) };
}

function updateButtons() {
  const working = activePhases.has(state?.phase);
  source.disabled = working || commandPending || !connected;
  start.disabled = working || commandPending || !connected || !source.value;
  start.hidden = working;
  start.firstChild.textContent = source.value === "live" ? "Suivre le journal " : "Lancer l’analyse ";
  stop.disabled = commandPending || !connected;
  stop.hidden = !working;
  pause.disabled = !frozenRows && !(state?.events.length);
}

function syncSources(configuration) {
  const serialized = JSON.stringify(configuration);
  if (serialized === lastSources) return;
  lastSources = serialized;
  const current = source.value;
  source.replaceChildren();
  if (configuration.archives.length > 1) {
    source.add(new Option("Captures historiques · toutes", "all"));
  }
  for (const capture of configuration.archives) {
    source.add(new Option(capture.name, capture.id));
  }
  if (configuration.live_source) {
    source.add(new Option("Direct · " + configuration.live_source, "live"));
  }
  if (!source.options.length) source.add(new Option("Aucune source configurée", ""));
  if (Array.from(source.options).some((option) => option.value === current)) source.value = current;
  else if (configuration.live_source) source.value = "live";
  const catalog = byId("catalog");
  catalog.dataset.available = String(configuration.catalog.available);
  catalog.textContent = configuration.catalog.available
    ? "Catalogue local ATT&CK " + (configuration.catalog.version || "chargé")
    : "Catalogue ATT&CK absent · triage actif";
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
  row.append(time, element("td", "", item.event_id), title,
    element("td", "", item.hostname || "—"));
  return row;
}

function drawLogs() {
  if (!state) return;
  const cases = currentCase();
  const members = cases?.members || [];
  const links = new Set(members.map((item) => item.evidence_ref));
  const term = byId("filter").value.trim().toLocaleLowerCase("fr");
  const onlyLinks = byId("only-links").checked;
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
    appendEmpty(caseList, state.counts.events ? "Les deux règles n’ont remonté aucun dossier dans les lignes traitées."
      : "Les dossiers apparaissent quand une règle correspond à une trace.");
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
    button.querySelector(".case-title").textContent = item.service_name || item.observation;
    button.querySelector(".case-host").textContent = item.hostname || "Hôte non renseigné";
  });
}

function traceButton(item, anchor) {
  const button = element("button", anchor ? "trace origin" : "trace");
  button.type = "button";
  button.dataset.ref = item.evidence_ref;
  button.append(
    element("b", "", anchor ? "Preuve de départ" : evidenceLabels[item.kind]),
    element("span", "", item.summary),
    element("small", "", item.evidence_ref),
  );
  button.addEventListener("click", () => chooseEvent(item));
  return button;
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

function drawCase() {
  const item = currentCase();
  if (!item) {
    appendEmpty(caseDetail, "La preuve de départ et les rapprochements apparaîtront ici.");
    lastGraph = "";
    return;
  }
  const graph = JSON.stringify(item);
  if (graph !== lastGraph) {
    const previous = new Set(Array.from(caseDetail.querySelectorAll("[data-ref]"), (node) => node.dataset.ref));
    const showMore = caseDetail.querySelector(".more-traces")?.open || false;
    lastGraph = graph;
    const content = element("div", "case-content");
    content.append(element("h3", "case-heading", item.observation));
    content.append(element("p", "case-reason", item.priority_reason));
    const map = element("div", "trace-map");
    const anchor = item.members.find((member) => member.evidence_ref === item.anchor_ref);
    map.append(traceButton(anchor, true));
    const linked = item.members.filter((member) => member.evidence_ref !== item.anchor_ref);
    const branches = (traces) => {
      const branch = element("ul", "branch");
      for (const trace of traces) {
        const entry = element("li");
        const node = traceButton(trace, false);
        if (!previous.has(trace.evidence_ref)) node.classList.add("new");
        entry.append(node);
        branch.append(entry);
      }
      return branch;
    };
    if (linked.length) {
      map.append(branches(linked.length > 3 ? linked.slice(0, 2) : linked));
      if (linked.length > 3) {
        const more = element("details", "more-traces");
        more.open = showMore;
        more.append(element("summary", "", "Voir " + (linked.length - 2) + " autres traces"), branches(linked.slice(2)));
        map.append(more);
      }
    } else {
      map.append(element("p", "branch-summary", "Preuve isolée à ce stade. Les prochains événements peuvent apporter du contexte."));
    }
    if (item.related_process_count > linked.length) {
      map.append(element("p", "branch-summary", formatter.format(item.related_process_count)
        + " traces du processus rapprochées dans la fenêtre de corrélation. Extrait affiché."));
    }
    content.append(map);
    const findings = element("div", "findings");
    const network = networkLabels[item.network_status];
    addFinding(findings, "Réseau", item.network_count ? formatter.format(item.network_count) + " · " + network : network);
    for (const candidate of item.attack_candidates) addFinding(findings, "Technique candidate", candidate.rationale, candidate);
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
    content.append(findings);
    caseDetail.replaceChildren(content);
  }
  caseDetail.querySelectorAll("[data-ref]").forEach((node) =>
    node.setAttribute("aria-pressed", String(node.dataset.ref === selectedEvent?.evidence_ref)));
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
    pause.textContent = "Figer l’affichage";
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
  byId("run-message").textContent = state.message + (state.source ? " · " + state.source : "");
  const description = state.mode === "archive" && state.configuration.archive_rate
    ? "Événements historiques · lecture cadencée pour la revue."
    : state.mode === "live" ? "Nouvelles lignes du collecteur · suivi continu." : "Les nouvelles lignes apparaissent ici.";
  byId("stream-description").textContent = description + (state.last_input ? " Dernière réception " + shortTime(state.last_input) + " UTC." : "");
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
  status.lastChild.textContent = up ? " Flux local connecté" : " Flux local interrompu · reconnexion";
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
source.addEventListener("change", updateButtons);
byId("filter").addEventListener("input", drawLogs);
byId("only-links").addEventListener("change", drawLogs);
pause.addEventListener("click", () => {
  frozenRows = frozenRows ? null : state.events;
  pause.setAttribute("aria-pressed", String(Boolean(frozenRows)));
  pause.textContent = frozenRows ? "Reprendre l’affichage" : "Figer l’affichage";
  drawLogs();
});
const stream = new EventSource("/api/stream");
stream.onopen = () => connectionStatus(true);
stream.onerror = () => connectionStatus(false);
stream.onmessage = (message) => drawState(JSON.parse(message.data));
