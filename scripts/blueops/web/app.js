// SPDX-License-Identifier: GPL-2.0-only
"use strict";
const root = document.getElementById("app"),
  dialog = document.getElementById("dialog");
const paths = {
  connections: "M9 7H6a5 5 0 0 0 0 10h3M15 7h3a5 5 0 0 1 0 10h-3M7 12h10",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  next: "M9 6l6 6-6 6",
  overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  cases: "M3 5h18v14H3z M3 13h5l2 3h4l2-3h5",
  coverage: "M3 4h18v12H3z M8 20h8 M12 16v4 M6 10h3l2-3 2 6 2-3h3",
  playbooks: "M4 3h16v18H4z M8 3v18 M12 8h4 M12 12h4",
  history: "M3 4v6h6 M3 10a9 9 0 1 1 1 7 M12 7v5l3 2",
  handled: "M21 12a9 9 0 1 1-5-8 M8 11l4 4 9-10",
  urgent: "M12 3l10 18H2z M12 9v5 M12 17v.1",
  search: "M18 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M16 16l5 5",
  sync: "M20 10A8 8 0 0 0 5 7l-2 3m0-6v6h6 M4 14a8 8 0 0 0 15 3l2-3m0 6v-6h-6",
  out: "M10 4H3v16h7 M8 12h13l-4-4 M21 12l-4 4",
  download: "M4 16v5h16v-5 M12 3v13l5-5 M12 16l-5-5",
  people: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M4 21v-2a8 5 0 0 1 16 0v2",
};
const icon = (k) =>
  '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="' +
  paths[k] +
  '"/></svg>';
const brand =
  '<div class="brand"><img class="logo" src="/ward.svg" alt=""><span><small>Ormus</small>Ward</span></div>';
const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const fmt = (t) =>
  t
    ? new Date(t * 1000).toLocaleString([], {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "Unknown";
const wid = (n) => "W-" + String(n).padStart(4, "0");
const hex = (a) =>
  Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
const badge = (v, k = "") =>
  '<span class="badge ' + k + '">' + esc(v) + "</span>";
const severity = (c) =>
  badge(
    "Level " + c.level,
    c.level >= 10 ? "urgent" : c.level >= 7 ? "warn" : "",
  );
const state = (c) =>
  c.state === "handled" ? "Handled" : c.ack ? "Investigating" : "Needs you";
const empty = (s) => '<div class="empty">' + esc(s) + "</div>";
const entry = (h, p, side = "") =>
  '<div class="entry"><div><h3>' +
  esc(h) +
  "</h3><p>" +
  esc(p) +
  "</p></div>" +
  side +
  "</div>";
const button = (id, label, cls = "") =>
  '<button class="' +
  cls +
  '" data-act="' +
  esc(id) +
  '">' +
  label +
  "</button>";
const sample = document.body.dataset.mode === "sample";
let token = sessionStorage.getItem("horus") || "",
  board,
  selected,
  detail,
  search = "",
  view = "overview",
  tab = "Timeline",
  filter = "Open",
  busy = false,
  serial = 0,
  toastTimer;
const views = {
  overview: "Overview",
  cases: "Cases",
  handled: "Handled",
  coverage: "Coverage",
  connections: "Connections",
  people: "Agents",
  playbooks: "Playbooks",
  history: "Activity",
};
async function api(route, data = {}) {
  const response = await fetch("/api/" + route, {
    method: "POST",
    headers: {
      ...(token ? { Authorization: "Bearer " + token } : {}),
      "Content-Type": "application/json",
    },
    body: JSON.stringify(data),
  });
  if (response.status === 401) throw Error("Pair this browser");
  const result = await response.json();
  if (!response.ok) throw Error(result.error || "Request failed");
  return result;
}
function toast(text) {
  const el = document.getElementById("toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 4800);
}
function login() {
  serial++;
  detail = null;
  search = "";
  selected = null;
  tab = "Timeline";
  view = "overview";
  filter = "Open";
  board = null;
  pendingReview = null;
  linkTarget = null;
  stopNotices();
  token = "";
  sessionStorage.removeItem("horus");
  root.innerHTML =
    '<div class="connect"><section>' +
    brand +
    (sample
      ? "<div><h1>Try Ward</h1><p>Explore a private copy of the sample cases. Changes last one hour.</p></div>" +
        button("sample", "Open demo", "primary")
      : "<div><h1>Sign in to Ward</h1><p>Confirm that you control the computer running Ward. This browser gets access for up to 12 hours.</p></div>" +
        button("pair", "Request pairing", "primary")) +
    "</section></div>";
}
async function newSample() {
  token = "";
  const session = await api("start");
  token = session.token;
  sessionStorage.setItem("horus", token);
  await refresh();
}
async function pair() {
  token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const hash = hex(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)),
    ),
  );
  const { org, code } = await api("pair", { hash });
  const fallback =
    "<p>Run this once in the Ward folder on the host. It authorizes this tab to manage cases. Only approve a request you started.</p>" +
    "<code>python3 -I scripts/horus.py --org " +
    esc(org) +
    " pair " +
    esc(code) +
    "</code>" +
    button("copy", "Copy command", "primary");
  root.innerHTML =
    '<div class="connect"><section>' +
    brand +
    '<div><div class="mono-label">' +
    esc(org) +
    "</div>" +
    "<h1>Approve this session</h1></div>" +
    fallback +
    '<div class="bar"><div class="waiting"><i class="dot"></i>Waiting for approval <span role="timer" id="remaining">3:00</span></div>' +
    button("cancel", "Cancel", "quiet") +
    "</div></section></div>";
  const pending = token;

  const start = Date.now();
  const timer = setInterval(async () => {
    if (token !== pending || board || Date.now() - start > 180000) {
      clearInterval(timer);
      if (token === pending && !board) login();
      return;
    }
    const seconds = Math.max(
      0,
      Math.ceil((start + 180000 - Date.now()) / 1000),
    );
    const remaining = document.getElementById("remaining");
    if (!remaining) return;
    remaining.textContent =
      Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
    try {
      const data = await api("board");
      if (token !== pending || board) return;
      clearInterval(timer);
      board = data;
      readLink();
      sessionStorage.setItem("horus", token);
      await refresh();
    } catch (e) {
      if (e.message !== "Pair this browser") toast(e.message);
    }
  }, 1800);
}
function list() {
  const term = search.toLowerCase();
  return board.cases.filter(
    (c) =>
      (view === "handled"
        ? c.state === "handled"
        : c.state === "open" && (filter === "Open" || filter === state(c))) &&
      [wid(c.id), c.asset, c.title, c.signal, c.project, c.owner]
        .join(" ")
        .toLowerCase()
        .includes(term),
  );
}
const plural = (n, noun) =>
  n.toLocaleString() + " " + noun + (n === 1 ? "" : "s");
const unclaimed = (c) => c.state === "open" && !c.ack;
const nextCheck = (c) => {
  if (c.state === "handled")
    return c.proof === "Signed match"
      ? "Ward verified the signed release against an approved playbook."
      : "A reviewer recorded an evidence reference.";
  if (c.proof === "Conflicting evidence")
    return "Compare the deployed file with the signed release record.";
  if (c.signal === "heartbeat")
    return "Confirm the monitor is running and wait for its next check-in before closing.";
  if (c.signal === "feed")
    return "Check collection and verify that fresh alerts are arriving.";
  if (c.signal === "availability")
    return "Check the last successful service check and confirm recovery with the owner.";
  if (c.signal === "521")
    return "Check the installation record before treating this as a compromise.";
  if (c.signal === "550")
    return "Check whether a planned change explains the new checksum.";
  if (c.signal === "backup")
    return c.source === "fixture"
      ? "Find the last successful restore test."
      : "Check the latest backup and restore records.";
  if (c.signal === "release")
    return "Check the build against an independent release record.";
  return c.owner
    ? "Confirm the change with the owner and check the evidence."
    : "Assign an owner and check the evidence.";
};
function render() {
  const open = board.cases.filter((c) => c.state === "open"),
    waiting = open.filter(unclaimed);
  const handled = board.cases.length - open.length;
  const counts = { cases: open.length, handled };
  const menu = Object.entries(views)
    .map(([key, val]) =>
      button(
        "nav-" + key,
        icon(key) +
          val +
          (key in counts ? "<small>" + counts[key] + "</small>" : ""),
        key === view ? "selected" : "",
      ),
    )
    .join("");
  const isCase = view === "cases" || view === "handled";
  const title =
    view === "overview"
      ? waiting.length
        ? plural(waiting.length, "case") +
          (waiting.length === 1 ? " needs" : " need") +
          " review"
        : "No cases awaiting review"
      : views[view];
  const subtitle = {
    overview: open.length
      ? plural(
          open.reduce((n, c) => n + c.count, 0),
          "event",
        ) +
        " grouped into " +
        plural(open.length, "open case") +
        ". " +
        (open.length - waiting.length) +
        " under investigation."
      : "Check collection and machine coverage for gaps.",
    cases: "Review changes, check evidence and record your decision.",
    connections: "Choose where to get notified and check delivery status.",
    handled:
      "Verified and human-reviewed outcomes. Reopen a case if new evidence arrives.",
    coverage: "Machine status, project assignments and coverage gaps.",
    people: "Registered identities and their current assignments.",
    playbooks:
      "Only exact, signed release matches qualify for automatic resolution.",
    history: "The latest 200 decisions, observations and delivery events.",
  };
  root.innerHTML =
    '<div class="shell"><aside>' +
    brand +
    '<div class="org"><div class="avatar">' +
    esc(board.org.slice(0, 2)) +
    "</div><div><strong>" +
    esc(board.org) +
    "</strong><small>" +
    esc(board.mode === "demo" ? "Sample workspace" : board.mode) +
    '</small></div></div><nav><div class="eyebrow mono-label">Workspace</div>' +
    menu +
    '</nav><div class="foot"><div class="local"><i class="dot"></i> Local · ' +
    (board.automation === "on" ? "Automation on" : "Observe only") +
    "</div>" +
    button("logout", icon("out") + "End session", "quiet") +
    '</div></aside><div class="content">' +
    '<header><div class="row">Ormus Ward <span>/</span> <strong>' +
    views[view] +
    '</strong></div><div class="row">' +
    (board.mode === "demo"
      ? badge(sample ? "Private demo · 1 hour" : "Sample data")
      : board.operations?.feed
        ? "Rule summary · " + fmt(board.operations.feed.updated)
        : board.last_sync
          ? "Collection · " + fmt(Number(board.last_sync))
          : "No indexer snapshot") +
    button("refresh", icon("sync") + "Refresh", "quiet") +
    "</div></header>" +
    (board.sync_error
      ? '<div class="notice">' + esc(board.sync_error) + "</div>"
      : "") +
    (board.operations?.gaps?.length && view !== "connections"
      ? '<div class="notice bar"><span>' +
        esc(board.operations.gaps[0]) +
        "</span>" +
        button("nav-connections", "Monitoring status" + icon("next"), "quiet") +
        "</div>"
      : "") +
    (board.mode !== "demo" &&
    !board.operations?.feed &&
    board.last_sync &&
    (!board.last_sync || Date.now() / 1000 - Number(board.last_sync) > 300)
      ? '<div class="notice">The indexer snapshot is stale. Check the source before relying on these counts.</div>'
      : "") +
    (board.mode !== "demo" &&
    board.last_sync &&
    (!board.fleet_sync || Date.now() / 1000 - Number(board.fleet_sync) > 300)
      ? '<div class="notice">Machine status is a snapshot. Last fleet check · ' +
        fmt(Number(board.fleet_sync)) +
        "</div>"
      : "") +
    '<div class="bar intro"><div><h1>' +
    title +
    "</h1><p>" +
    subtitle[view] +
    "</p></div>" +
    (view === "overview" && sample ? button("drill", "Run alert drill") : "") +
    (view === "overview" && waiting.length
      ? button(
          "open-" + waiting[0].id,
          "Review first case" + icon("arrow"),
          "primary",
        )
      : "") +
    ((view === "cases" || (view === "overview" && !waiting.length)) &&
    board.dashboard
      ? '<a class="button" rel="noopener noreferrer" target="_blank" href="' +
        esc(board.dashboard) +
        '">Open Wazuh ↗</a>'
      : "") +
    "</div>" +
    (isCase
      ? '<div class="split"><section class="panel"><div class="filters"><div class="search">' +
        icon("search") +
        '<input type="search" id="query" aria-label="Search cases" placeholder="Search cases, rules, machines" value="' +
        esc(search) +
        '"></div>' +
        (view === "cases"
          ? '<div class="filter">' +
            ["Open", "Needs you", "Investigating"]
              .map((f) =>
                button("filter-" + f, f, filter === f ? "selected" : ""),
              )
              .join("") +
            "</div>"
          : "") +
        '</div><div id="list"></div></section><section id="detail" class="panel detail"></section></div>'
      : other()) +
    "</div></div>";
  if (isCase) renderCases();
}
function renderCases() {
  const cases = list();
  document.getElementById("list").innerHTML =
    cases
      .map((c) =>
        button(
          "case-" + c.id,
          '<div class="bar"><span class="row">' +
            severity(c) +
            '<span class="mono">' +
            wid(c.id) +
            '</span></span><span class="sub">' +
            esc(fmt(c.updated)) +
            "</span></div><strong>" +
            esc(c.title) +
            '</strong><div class="bar sub"><span>' +
            esc(c.asset) +
            " · " +
            c.count +
            " event" +
            (c.count === 1 ? "" : "s") +
            "</span><span>" +
            state(c) +
            "</span></div>",
          "case" + (selected === c.id ? " selected" : ""),
        ),
      )
      .join("") || empty("No matching cases");
  const node = document.getElementById("detail");
  if (!cases.length) {
    node.innerHTML = empty("No case selected");
    return;
  }
  if (!detail || detail.case.id !== selected) {
    node.innerHTML = empty("Loading case…");
    return;
  }
  const c = detail.case,
    assessment =
      detail.assessment_current &&
      detail.history.find((e) => e.kind === "assessment");
  const tabs = ["Timeline", "Evidence", "Delivery"];
  const fields = [
    ["Machine", c.asset],
    ["Rule", c.signal],
    ["Events", c.count],
    ["Project", c.project || "Unassigned"],
    ["Owner", c.owner || "Unassigned"],
    ["Source", c.source],
  ];
  const act =
    c.state === "handled"
      ? button("reopen", "Reopen case")
      : (!c.ack ? button("ack", "Acknowledge", "primary") : "") +
        button("resolve", "Record resolution");
  const section =
    tab === "Timeline"
      ? '<div class="pad">' + detail.history.map(timeline).join("") + "</div>"
      : tab === "Evidence"
        ? entry("Verification", c.proof) +
          detail.receipts.map((r) => entry(r.result, r.record)).join("") +
          detail.events
            .map((e) =>
              entry(
                fmt(e.at) + " · " + e.source,
                e.digest || "Event fingerprint · " + e.uid.slice(0, 20),
                badge("Level " + e.level),
              ),
            )
            .join("")
        : detail.delivery
            .map((d) =>
              entry(
                d.target + " · revision " + d.rev,
                d.tries + " attempts · " + fmt(d.due),
                badge(
                  d.state === "pending" && !board.routes.includes(d.target)
                    ? "In-app only"
                    : d.state,
                ),
              ),
            )
            .join("") || empty("No deliveries");
  node.innerHTML =
    '<div class="pad"><div class="bar"><div class="row"><span class="mono">' +
    wid(c.id) +
    " / R" +
    c.rev +
    "</span>" +
    severity(c) +
    "</div>" +
    badge(state(c), c.state === "handled" ? "ok" : "") +
    "</div>" +
    "<h2>" +
    esc(c.title) +
    "</h2><dl>" +
    fields
      .map(([k, v]) => "<div><dt>" + k + "</dt><dd>" + esc(v) + "</dd></div>")
      .join("") +
    "</dl>" +
    '<div class="horus"><div class="bar"><strong>' +
    (assessment
      ? "Local assessment"
      : c.state === "handled"
        ? "Outcome"
        : "Next check") +
    '</strong><span class="sub">' +
    (assessment ? "Horus · advisory" : esc(c.proof)) +
    "</span></div><p>" +
    esc(assessment?.detail || nextCheck(c)) +
    "</p>" +
    (sample
      ? '<span class="sub">Sample workspace · local model offline</span>'
      : pendingReview?.id === c.id
        ? '<span role="status">Reviewing locally…</span>'
        : button(
            "assess",
            assessment ? "Review again with Horus" : "Ask Horus to review",
            "quiet",
          )) +
    "</div>" +
    '<div class="actions">' +
    act +
    button("export", icon("download") + "Evidence") +
    (sample ? "" : button("link", icon("connections") + "Copy link", "quiet")) +
    "</div></div>" +
    '<div class="tabs">' +
    tabs
      .map((t) => button("tab-" + t, t, tab === t ? "selected" : ""))
      .join("") +
    "</div>" +
    section;
}
function timeline(e) {
  return (
    '<div class="event"><div class="bar"><b>' +
    esc(e.actor) +
    " · " +
    esc(e.kind) +
    '</b><span class="sub">' +
    fmt(e.at) +
    "</span></div><p>" +
    esc(e.detail) +
    "</p></div>"
  );
}
function other() {
  const wrap = (h, entries, ctl = "") =>
    '<section class="panel">' +
    entry(h, "", ctl) +
    (entries || empty("No records yet")) +
    "</section>";
  if (view === "overview") {
    const summary = board.summary;
    const alertCount = (min, max) =>
      Object.entries(summary.levels).reduce(
        (n, [k, v]) => n + (Number(k) >= min && Number(k) <= max ? v : 0),
        0,
      );
    let chart = empty("No Wazuh snapshot yet");
    if (summary) {
      const hour = Math.floor(Number(board.last_sync) / 3600);
      const bins = Array.from(
        { length: 25 },
        (_, i) => summary.hours[hour - 24 + i] || 0,
      );
      const max = Math.max(1, ...bins);
      chart =
        '<div class="total">' +
        alertCount(0, 16).toLocaleString() +
        '</div><div class="bars">' +
        bins
          .map((n, i) => {
            const label =
              fmt((hour - 24 + i) * 3600) + " · " + plural(n, "alert");
            const h = (96 * n) / max;
            return (
              '<svg viewBox="0 0 20 100" preserveAspectRatio="none" role="img" aria-label="' +
              esc(label) +
              '"><title>' +
              esc(label) +
              '</title><rect x="0" y="' +
              (100 - h) +
              '" width="20" height="' +
              h +
              '" rx="3"/></svg>'
            );
          })
          .join("") +
        '</div><div class="bar sub"><span>24h ago</span><span>Snapshot</span></div><div class="bands">' +
        [
          ["Critical", 15, 16],
          ["High", 12, 14],
          ["Medium", 7, 11],
          ["Low", 0, 6],
        ]
          .map(
            ([k, lo, hi]) =>
              '<div class="bar"><span>' +
              k +
              ' <span class="sub">· ' +
              (lo === 15 ? "15+" : lo + "–" + hi) +
              "</span></span><strong>" +
              alertCount(lo, hi).toLocaleString() +
              "</strong></div>",
          )
          .join("") +
        "</div>";
    }
    const feed = board.operations?.feed;
    if (feed)
      chart = feed.updated
        ? '<div class="total">' +
          feed.count.toLocaleString() +
          "</div><p>Level 10+ alerts across " +
          plural(feed.groups, "rule") +
          '</p><p class="sub">Summary as of ' +
          esc(fmt(feed.updated)) +
          "</p>"
        : empty("Waiting for a fresh alert summary");
    const active = board.assets.filter((a) => a.health === "active").length;
    const gaps = board.assets.filter((a) => a.health !== "active");
    const waiting = board.cases.filter(unclaimed),
      claimed = board.cases.filter((c) => c.state === "open" && c.ack);
    const handled = board.cases
      .filter((c) => c.state === "handled")
      .sort((a, b) => b.updated - a.updated);
    const card = (h, rows, nav, limit = 3) => {
      if (!rows.length) return "";
      return (
        '<section class="panel"><div class="bar cap"><h2>' +
        h +
        "</h2>" +
        button(
          nav === "handled"
            ? "nav-handled"
            : rows[0].ack
              ? "show-Investigating"
              : "show-Needs you",
          (rows.length === 1 ? "Open case" : "View all " + rows.length) +
            icon("next"),
          "quiet",
        ) +
        "</div>" +
        rows
          .slice(0, limit)
          .map((c) => {
            const resolved = c.state === "handled";
            return button(
              "open-" + c.id,
              '<span class="statusIcon ' +
                (resolved
                  ? "done"
                  : c.ack
                    ? "claimed"
                    : c.level >= 10
                      ? "high"
                      : "review") +
                '">' +
                icon(
                  resolved
                    ? "handled"
                    : c.ack
                      ? "history"
                      : c.level >= 10
                        ? "urgent"
                        : "cases",
                ) +
                "</span>" +
                '<span class="copy"><strong>' +
                esc(c.title) +
                "</strong><span>" +
                esc(nextCheck(c)) +
                "</span>" +
                '<span class="meta">' +
                esc(c.asset) +
                " · " +
                esc(c.project || "Unassigned") +
                " · " +
                plural(c.count, "event") +
                " · " +
                esc(fmt(c.updated)) +
                "</span></span>" +
                (resolved
                  ? badge(
                      c.proof === "Signed match" ? "Playbook" : "Reviewer",
                      "ok",
                    )
                  : severity(c)) +
                icon("next"),
              "summaryRow",
            );
          })
          .join("") +
        "</section>"
      );
    };
    const failed = deliveryProblems();
    return (
      '<div class="home"><div class="stack">' +
      (failed.length
        ? button(
            "nav-connections",
            plural(failed.length, "delivery issue") +
              " in recent attempts" +
              icon("next"),
            "failure",
          )
        : "") +
      card("Needs you", waiting, "cases", 5) +
      card("Under investigation", claimed, "cases") +
      card("Recently handled", handled, "handled") +
      (board.cases.length
        ? ""
        : empty("No cases recorded in this workspace.")) +
      '</div><div class="stack"><section class="panel pad"><div class="bar"><h2>Wazuh alerts</h2><span class="sub">Last 24 hours</span></div>' +
      chart +
      '<p class="sub note">' +
      (feed
        ? "Each case event represents a new rule summary. Counts cover the 24 hours before the last update."
        : "Ward opens cases for Wazuh alerts at level 10 and above.") +
      "</p></section>" +
      '<section class="panel pad"><div class="bar"><h2>Coverage</h2>' +
      icon("coverage") +
      '</div><p class="fleet">' +
      (board.assets.length
        ? active +
          " of " +
          board.assets.length +
          (board.mode === "demo"
            ? " machines reporting"
            : " active at last check")
        : "No machines registered") +
      "</p>" +
      gaps
        .slice(0, 3)
        .map(
          (a) =>
            '<p class="sub">' + esc(a.asset) + " · " + esc(a.health) + "</p>",
        )
        .join("") +
      button("nav-coverage", "View machines" + icon("arrow"), "quiet") +
      "</section></div></div>"
    );
  }
  if (view === "connections") {
    const routes = [
      ["owner", "New cases", "Notify the owner when a case opens."],
      [
        "fallback",
        "Escalation",
        "Notify backup after 15 minutes without human acknowledgement.",
      ],
      ["digest", "Outcomes", "Send a reference when a case is resolved."],
    ];
    const enabled =
      notifyEnabled &&
      "Notification" in window &&
      Notification.permission === "granted";
    const count = (role) =>
      board.agents.filter(
        (a) => a.role === role && a.expires > Date.now() / 1000,
      ).length;
    return (
      '<div class="stack">' +
      (board.operations
        ? wrap(
            "Monitoring status",
            board.operations.gaps
              .map((g) => entry(g, "", badge("Needs review", "warn")))
              .join("") +
              Object.entries(board.operations.workers)
                .map(([k, v]) =>
                  entry(
                    {
                      sweep: "Deadlines and heartbeats",
                      review: "Horus reviews",
                      digest: "Rule summary reader",
                      delivery: "Webhook delivery",
                      wazuh: "Indexer reader",
                    }[k] || k,
                    "Last check · " + fmt(v.at),
                    badge(
                      v.ok ? "Running" : "Check worker",
                      v.ok ? "ok" : "warn",
                    ),
                  ),
                )
                .join("") +
              board.operations.heartbeats
                .map((w) =>
                  entry(
                    w.asset,
                    "Check-in expected within " +
                      w.timeout +
                      " seconds · last seen " +
                      fmt(w.seen),
                    badge(
                      w.incident ? "Missed" : w.seen ? "Received" : "Waiting",
                      w.incident ? "warn" : "",
                    ),
                  ),
                )
                .join(""),
          )
        : "") +
      wrap(
        "This browser",
        entry(
          "Desktop notifications",
          "Get a private ping when this tab is in the background. Each check combines new requests into one notification without case details.",
          '<div class="filter">' +
            [
              ["off", "Off"],
              ["urgent", "Level 10+"],
              ["all", "All reviews"],
            ]
              .map(([id, label]) =>
                button(
                  "notify-" + id,
                  label,
                  (enabled ? notifyEnabled : "off") === id ? "selected" : "",
                ),
              )
              .join("") +
            "</div>",
        ),
      ) +
      wrap(
        "Signed webhooks",
        routes
          .map(([k, h, p]) =>
            entry(
              h,
              p,
              board.routes.includes(k)
                ? badge("Configured", "ok")
                : badge("In-app only"),
            ),
          )
          .join(""),
      ) +
      wrap(
        "Project access",
        entry(
          "Herdr and project agents",
          "Receive an inbox and submit unverified references.",
          badge(count("agent") + " active grants"),
        ) +
          entry(
            "MCP assistants",
            "Read a project brief and check a case by number.",
            badge(count("observer") + " active grants"),
          ) +
          entry(
            "External monitors",
            "Submit structured changes for assigned machines.",
            badge(count("sensor") + " active grants"),
          ),
        '<div class="row">' +
          button("setup", "Connection guide") +
          button("nav-people", "View identities") +
          "</div>",
      ) +
      wrap(
        "Delivery issues · latest 200 records",
        deliveryProblems()
          .map((d) =>
            entry(
              wid(d.case_id) + " · " + d.target,
              d.state + " · " + plural(d.tries, "attempt"),
              button("open-" + d.case_id, "Open case"),
            ),
          )
          .join("") ||
          empty("No failed or uncertain deliveries in recent records."),
      ) +
      "</div>"
    );
  }
  if (view === "coverage")
    return wrap(
      "Fleet",
      board.assets
        .map((a) =>
          entry(
            a.asset,
            (a.project || "Project unassigned") +
              " · " +
              (a.owner || "Owner unassigned") +
              " · " +
              fmt(a.seen),
            '<div class="row">' +
              badge(a.health, a.health === "active" ? "ok" : "warn") +
              button("edit-" + a.asset, "Assign") +
              "</div>",
          ),
        )
        .join(""),
      button("assign", "Add asset", "primary"),
    );
  if (view === "people")
    return (
      '<div class="stack">' +
      wrap(
        "Identities",
        board.agents
          .map((a) =>
            entry(
              a.name,
              a.role + " · " + a.project + " · " + a.session,
              badge(
                a.expires < Date.now() / 1000
                  ? "Expired"
                  : "Until " + fmt(a.expires),
              ),
            ),
          )
          .join(""),
      ) +
      wrap(
        "Projects without an active agent",
        board.assets
          .filter(
            (a) =>
              !board.agents.some(
                (g) =>
                  g.role === "agent" &&
                  g.project === a.project &&
                  g.expires > Date.now() / 1000,
              ),
          )
          .map((a) => entry(a.asset, a.project || "Project unassigned"))
          .join(""),
      ) +
      "</div>"
    );
  if (view === "playbooks")
    return (
      '<div class="stack">' +
      wrap(
        "Release automation",
        entry(
          board.automation === "on" ? "Automation enabled" : "Observe only",
          "Urgent cases and disputed evidence always require review.",
          button("toggle", board.automation === "on" ? "Pause" : "Enable"),
        ),
      ) +
      wrap(
        "Approved release digests",
        board.policies
          .map((p) =>
            entry(
              p.asset + " · #" + p.id + " · until " + fmt(p.until),
              p.digest,
              p.revoked
                ? badge("Revoked")
                : p.until < Date.now() / 1000
                  ? badge("Expired")
                  : button("remove-" + p.id, "Revoke"),
            ),
          )
          .join(""),
        button("approve", "New playbook", "primary"),
      ) +
      "</div>"
    );
  return (
    '<section class="panel pad">' +
    (board.history
      .map((e) =>
        timeline({
          ...e,
          actor: (e.case_id ? wid(e.case_id) + " · " : "") + e.actor,
        }),
      )
      .join("") || empty("No activity")) +
    "</section>"
  );
}
async function refresh(redraw = true) {
  const id = ++serial;
  if (redraw) {
    const b = await api("board");
    if (id !== serial) return;
    announce(board, b);
    if (!board) {
      board = b;
      readLink();
    } else board = b;
  }
  if (view === "cases" || view === "handled") {
    const items = list();
    if (!items.some((c) => c.id === selected)) selected = items[0]?.id;
    const d = selected ? await api("case", { id: selected }) : null;
    if (id !== serial) return;
    detail = d;
  }
  if (redraw) render();
  else renderCases();
  if (linkTarget) {
    if (linkTarget !== selected || detail?.case.id !== linkTarget) {
      view = "overview";
      selected = null;
      detail = null;
      render();
      toast("Case unavailable in this workspace.");
    } else if (innerWidth <= 715)
      document.getElementById("detail").scrollIntoView();
    linkTarget = null;
  }
}
function form(title, notice, fields, submit) {
  dialog.innerHTML =
    '<form class="stack"><h2>' +
    esc(title) +
    "</h2><p>" +
    esc(notice) +
    "</p>" +
    fields
      .map(
        ([key, label, value = "", type = "text"]) =>
          "<label>" +
          label +
          '<input type="' +
          type +
          '" name="' +
          key +
          '" required value="' +
          esc(value) +
          '"></label>',
      )
      .join("") +
    '<div class="actions"><button type="button" data-act="close">Cancel</button><button class="primary" type="submit">Confirm</button></div></form>';
  dialog.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    const b = e.submitter;
    b.disabled = true;
    try {
      await submit(Object.fromEntries(new FormData(e.target)));
      dialog.close();
      await refresh();
    } catch (err) {
      dialog.querySelector("p").textContent = err.message;
    } finally {
      b.disabled = false;
    }
  };
  dialog.showModal();
}
let pendingReview = null,
  linkTarget = null,
  notifyEnabled = false,
  popup = null;
const deliveryProblems = () =>
  board.deliveries.filter((d) =>
    ["uncertain", "exhausted", "rejected"].includes(d.state),
  );
async function investigate(ref) {
  try {
    await api("assess", ref);
    if (pendingReview !== ref) return;
    toast("Local review saved for " + wid(ref.id));
    if (!busy && selected === ref.id && document.getElementById("detail"))
      await refresh(false);
  } catch (e) {
    if (pendingReview !== ref) return;
    if (e.message === "Pair this browser") login();
    else toast(e.message);
  } finally {
    if (pendingReview === ref) {
      pendingReview = null;
      if (selected === ref.id && document.getElementById("detail"))
        renderCases();
    }
  }
}
function stopNotices() {
  notifyEnabled = false;
  popup?.close();
  popup = null;
}
async function toggleNotifications(mode) {
  if (mode === "off") stopNotices();
  else {
    if (
      !("Notification" in window) ||
      (await Notification.requestPermission()) !== "granted"
    )
      return toast("Notifications are unavailable. Check browser permissions.");
    notifyEnabled = mode;
  }
  render();
}
function announce(prior, b) {
  if (!prior || !notifyEnabled || !document.hidden) return;
  const last = new Map(prior.cases.map((c) => [c.id, c]));
  const changed = b.cases.filter((c) => {
    const prev = last.get(c.id);
    return (
      unclaimed(c) &&
      (notifyEnabled !== "urgent" || c.level >= 10) &&
      (!prev ||
        !unclaimed(prev) ||
        c.level > prev.level ||
        c.proof !== prev.proof)
    );
  });
  if (!changed.length) return;
  try {
    popup?.close();
    const current = token;
    popup = new Notification("Ward", {
      body: "New activity needs review.",
      tag: "ward-" + b.org,
    });
    popup.onclick = () => {
      if (token !== current) return;
      window.focus();
      if (busy || dialog.open) return;
      if (
        changed.length === 1 &&
        board.cases.some((c) => c.id === changed[0].id && unclaimed(c))
      ) {
        busy = true;
        openCase(changed[0].id)
          .catch((e) => toast(e.message))
          .finally(() => {
            busy = false;
          });
      } else root.querySelector('[data-act="nav-overview"]')?.click();
    };
  } catch {
    stopNotices();
    toast("Desktop notifications unavailable.");
  }
}
function selectCase(c) {
  view = c.state === "handled" ? "handled" : "cases";
  filter = "Open";
  search = "";
  tab = "Timeline";
  selected = c.id;
}
async function openCase(id) {
  const c = board.cases.find((c) => c.id === id);
  if (!c) return toast("Case unavailable.");
  selectCase(c);
  await refresh();
  if (selected !== id) {
    view = "overview";
    selected = null;
    detail = null;
    render();
    toast("Case changed. Check the overview.");
    return;
  }
  if (innerWidth <= 715) document.getElementById("detail").scrollIntoView();
  else window.scrollTo(0, 0);
}
function readLink() {
  if (!location.hash) return;
  const [part, org, id, rev] = location.hash.split("/");
  history.replaceState(null, "", "/");
  const c = board.cases.find((c) => String(c.id) === id);
  if (part !== "#case" || org !== board.org || !c)
    return toast("Case unavailable in this workspace.");
  selectCase(c);
  linkTarget = c.id;
  if (String(c.rev) !== rev)
    toast("Case changed since this link was shared. Showing current evidence.");
}
window.addEventListener("hashchange", () => {
  if (board && !busy && !dialog.open) {
    readLink();
    refresh().catch((e) => toast(e.message));
  }
});

async function act(a) {
  if (a === "setup") {
    dialog.innerHTML =
      '<div class="stack"><h2>Connect a project</h2>' +
      "<p>Start in Coverage. Assign a machine, a project and the person who should review changes.</p>" +
      "<p>On the Ward host, choose a separate identity for each tool. Replace the sample names below with your own.</p>" +
      [
        ["Herdr · opted-in session", "bind studio-agent studio"],
        ["MCP · read only", "grant assistant observer studio desktop"],
        ["Monitor · submit events", "grant monitor sensor studio intake"],
      ]
        .map(
          ([label, cmd]) =>
            "<div><h3>" +
            label +
            "</h3><code>python3 -I scripts/horus.py --org " +
            esc(board.org) +
            " " +
            cmd +
            "</code></div>",
        )
        .join("") +
      "<p>Grants expire after one day. Keep credentials private. See docs/horus.md in your checkout for client setup and delivery routes.</p>" +
      button("close", "Done", "primary") +
      "</div>";
    dialog.showModal();
    return;
  }
  if (a === "drill" && sample) {
    const { id } = await api("drill");
    await refresh();
    await openCase(id);
    toast("Three synthetic alerts grouped into one case. No messages sent.");
    return;
  }
  if (a === "copy") {
    try {
      await navigator.clipboard.writeText(
        root.querySelector("code").textContent,
      );
      toast("Pairing command copied");
    } catch {
      toast("Select the command to copy it manually.");
    }
    return;
  }
  if (a.startsWith("notify-")) return toggleNotifications(a.slice(7));
  if (a.startsWith("open-")) return openCase(Number(a.slice(5)));
  if (a === "link") {
    try {
      await navigator.clipboard.writeText(
        location.origin +
          "/#case/" +
          board.org +
          "/" +
          detail.case.id +
          "/" +
          detail.case.rev,
      );
      toast("Case link copied. Requires a paired browser.");
    } catch {
      toast("Clipboard unavailable");
    }
    return;
  }

  if (a === "close") {
    dialog.close();
    return;
  }
  if (a === "cancel") return login();
  if (a === "pair") return pair();
  if (a === "sample") return newSample();
  if (a === "logout") {
    await api("logout");
    return login();
  }
  if (a === "refresh") return refresh();
  if (a.startsWith("nav-") || a.startsWith("show-")) {
    view = a.startsWith("show-") ? "cases" : a.slice(4);
    tab = "Timeline";
    filter = a.startsWith("show-") ? a.slice(5) : "Open";
    search = "";
    selected = null;
    await refresh();
    window.scrollTo(0, 0);
    return;
  }
  if (a.startsWith("filter-")) {
    filter = a.slice(7);
    return refresh();
  }
  if (a.startsWith("tab-")) {
    tab = a.slice(4);
    return renderCases();
  }
  if (a.startsWith("case-")) {
    selected = Number(a.slice(5));
    tab = "Timeline";
    await refresh(false);
    if (innerWidth <= 715) document.getElementById("detail").scrollIntoView();
    return;
  }
  const ref = { id: detail?.case.id, rev: detail?.case.rev };
  if (a === "export") {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(
      new Blob([JSON.stringify({ org: board.org, ...detail }, null, 2)], {
        type: "application/json",
      }),
    );
    link.download = wid(ref.id) + "-evidence.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 2000);
    return;
  }
  if (a === "approve")
    return form(
      "Approve a release digest",
      "Use an independently reviewed digest for a registered asset.",
      [
        ["asset", "Asset"],
        ["digest", "SHA-256"],
        ["date", "Expires at local time", "", "datetime-local"],
      ],
      (p) =>
        api("approve", {
          ...p,
          until: Math.floor(new Date(p.date).getTime() / 1000),
        }),
    );
  if (a === "assign" || a.startsWith("edit-")) {
    const machine = board.assets.find((x) => x.asset === a.slice(5));
    return form(
      "Assign a machine",
      "An opted-in project agent can see open cases on this machine.",
      [
        ["asset", "Machine", machine?.asset],
        ["project", "Project", machine?.project],
        ["owner", "Human owner", machine?.owner],
      ],
      (p) => api("assign", p),
    );
  }
  if (a === "toggle") {
    const value = board.automation === "on" ? "off" : "on";
    return form(
      "Turn automation " + value + "?",
      "Applies to future signed release checks in this workspace.",
      [],
      () => api("automation", { value }),
    );
  }
  if (a.startsWith("remove-"))
    return form(
      "Revoke this playbook?",
      "Future checks cannot use this approval.",
      [],
      () => api("revoke", { id: Number(a.slice(7)) }),
    );
  if (a === "resolve")
    return form(
      "Record review for " + wid(ref.id),
      "Provide the reference for the independent check you performed. Use a ticket ID without personal information.",
      [["reference", "Evidence reference"]],
      (p) => api("decide", { ...ref, ...p, action: "resolve" }),
    );
  if (a === "assess") {
    if (pendingReview) return toast("A local review is already running.");
    pendingReview = ref;
    renderCases();
    void investigate(ref);
    return;
  }
  await api("decide", { ...ref, action: a });
  return refresh();
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-act]");
  if (!b || busy) return;
  busy = true;
  b.disabled = true;
  try {
    await act(b.dataset.act);
  } catch (err) {
    if (err.message === "Pair this browser") login();
    else toast(err.message);
  } finally {
    busy = false;
    b.disabled = false;
  }
});
document.addEventListener("input", (e) => {
  if (e.target.id === "query") {
    search = e.target.value;
    refresh(false).catch((err) => toast(err.message));
  }
});
setInterval(
  () => {
    if (
      !board ||
      busy ||
      (document.hidden && !notifyEnabled) ||
      dialog.open ||
      document.activeElement?.id === "query"
    )
      return;
    refresh().catch((error) => {
      if (error.message === "Pair this browser") login();
      else toast("Unable to refresh Ward");
    });
  },
  sample ? 60000 : 15000,
);
if (token)
  refresh().catch(() => {
    login();
    if (sample) newSample().catch((e) => toast(e.message));
  });
else if (sample)
  newSample().catch((e) => {
    login();
    toast(e.message);
  });
else login();
