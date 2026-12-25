"use strict";
// No framework and no inline code: the page runs under a strict content policy.
const token = location.hash.slice(1) || sessionStorage.getItem("token") || "";
sessionStorage.setItem("token", token);
history.replaceState(null, "", location.pathname);

const $ = (id) => document.getElementById(id);
let state = null, log = null, tab = "requests", drawn = "";

// h builds elements. Text always goes in as text, never as markup.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  e.append(...kids.flat(9).filter((x) => x != null && x !== false));
  return e;
}

async function api(path, body) {
  const r = await fetch("/api/" + path, { method: body ? "POST" : "GET", headers: { Authorization: "Bearer " + token }, body: body && JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error);
  return j;
}

const ago = (t) => {
  const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
  return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + " min ago" : s < 86400 ? Math.floor(s / 3600) + " h ago" : new Date(t).toLocaleDateString();
};
const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const status = (cls, text) => h("span", { class: "s " + cls }, text);
const table = (heads, rows) => h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map((x) => h("th", {}, x)))), h("tbody", {}, rows)));
const btn = (text, cls, onclick) => h("button", { type: "button", class: "act " + cls, onclick }, text);

// ask opens a dialog, runs the action and shows its error in place.
function ask({ title, body, fields = [], button, danger, wide, run }) {
  const err = h("p", { class: "err", role: "alert", hidden: true });
  const go = h("button", { class: "act " + (danger ? "danger" : "main"), type: "submit" }, button);
  const inputs = {};
  const rows = fields.map((f) => {
    if (f.options) {
      inputs[f.name] = f.options.map((o) => h("input", { type: "checkbox", value: o }));
      return h("fieldset", { style: null, class: "card" }, h("legend", {}, f.label), inputs[f.name].map((i) => h("label", { class: "check" }, i, i.value)));
    }
    inputs[f.name] = h("input", { type: f.type || "text", value: f.value, required: !f.optional, autocomplete: "off", min: f.min, max: f.max });
    return h("label", {}, f.label, inputs[f.name]);
  });
  const form = $("form");
  form.replaceChildren(h("h1", { id: "dtitle" }, title), ...(body || []), ...rows, err, h("div", { class: "row" }, go, btn("Cancel", "", () => $("dialog").close())));
  form.oninput = () => { err.hidden = true; };
  form.onsubmit = async (e) => {
    e.preventDefault();
    go.disabled = true;
    err.hidden = true;
    const v = {};
    for (const [k, i] of Object.entries(inputs)) v[k] = Array.isArray(i) ? i.filter((x) => x.checked).map((x) => x.value) : i.type === "number" ? +i.value : i.value;
    try {
      const keep = await run(v);
      if (!keep) $("dialog").close();
      refresh();
    } catch (x) {
      err.textContent = x.message;
      err.hidden = false;
    }
    go.disabled = false;
  };
  $("dialog").className = wide ? "wide" : "";
  $("dialog").showModal();
  form.querySelector("input:not([type=checkbox])")?.focus();
}
const pass = { name: "passphrase", label: "Approval passphrase", type: "password" };

const sentence = (r) => [h("b", {}, r.who), r.who !== r.user && [", answering to ", h("b", {}, r.user), ","], " wants ", h("b", {}, r.action), " on ", h("b", {}, r.resource)];

function decide(r, approve) {
  ask({
    title: approve ? "Approve this request" : "Deny this request",
    body: [h("p", {}, sentence(r)), r.summary && h("pre", {}, r.summary), h("p", { class: "meta" }, approve ? (r.exact ? "Covers exactly this call, one time." : "Covers " + r.action + " for " + r.window + ".") : "The request can't be approved after this.")],
    fields: [{ name: "reason", label: "Comment for the log", optional: true }, pass],
    button: approve ? "Approve" : "Deny", danger: !approve,
    run: (v) => api("decide", { id: r.id, approve, ...v }).then(() => false),
  });
}

const views = {
  requests() {
    const open = state.requests.filter((r) => r.state === "waiting" && r.can_decide);
    const rest = state.requests.filter((r) => !open.includes(r)).slice(0, 40);
    return [
      h("h1", {}, open.length ? open.length + (open.length > 1 ? " requests need you" : " request needs you") : "Nothing needs you"),
      h("p", { class: "lead" }, "You see the exact action before you decide. Your approval is signed on this device and every gateway checks it."),
      open.map((r) => h("article", { class: "card" }, h("p", { class: "ask" }, sentence(r)), h("p", { class: "meta" }, r.reason ? "Reason: " + r.reason + " · " : "", ago(r.created)),
        r.summary && h("pre", {}, r.summary), h("div", { class: "row" }, btn("Approve", "main", () => decide(r, true)), btn("Deny", "danger", () => decide(r, false))))),
      rest.length > 0 && [h("h2", {}, "Other requests"), table(["When", "Who", "Wants", "State"], rest.map((r) => h("tr", {}, h("td", {}, ago(r.created)), h("td", {}, r.who), h("td", {}, r.action + " on " + r.resource,
        r.summary && h("div", { class: "mono soft" }, r.summary.split("\n")[0])), h("td", {}, status(r.state === "denied" ? "bad" : r.state === "approved" ? "ok" : r.state === "waiting" ? "warn" : "soft", r.state)))))],
    ];
  },
  access() {
    const how = (r) => ({ ssh: "lockdown ssh " + (r.logins?.[0] || "") + "@" + r.resource, postgres: "lockdown psql " + r.resource, tcp: "lockdown nc " + r.resource + " " + r.address.split(":").pop() }[r.type] || "http://" + r.address.replace(/:80$/, ""));
    return [
      h("h1", {}, "What you can reach"),
      h("p", { class: "lead" }, "Decided by the signed policy, version " + state.policy + ". You never handle the passwords or keys of these systems."),
      state.access.length ? table(["Resource", "Use it with", "Your rights"], state.access.map((r) => h("tr", {}, h("td", {}, h("b", {}, r.resource), h("div", { class: "soft" }, r.type)), h("td", {}, h("span", { class: "mono" }, how(r))),
        h("td", {}, Object.entries(r.actions).sort().map(([a, v]) => h("div", { class: "right" }, status(v === "allow" ? "ok" : v === "deny" ? "soft" : "warn", a + ": " + v),
          v.includes("approval") && btn("Request", "small", () => ask({ title: "Request " + a + " on " + r.resource, fields: [{ name: "reason", label: "Why you need it" }], button: "Send request",
            run: (x) => api("request", { resource: r.resource, action: a, ...x }).then(() => false) }))))))))
        : h("p", { class: "empty" }, "The policy gives this identity no access yet."),
    ];
  },
  agents() {
    const agents = state.nodes.filter((n) => n.kind === "agent");
    return [
      h("h1", {}, "AI agents"),
      h("p", { class: "lead" }, "An agent has its own identity and answers to one person. It can act only while a task from that person is running, and never beyond what both may do."),
      agents.length ? agents.map((n) => {
        const tasks = state.tasks.filter((t) => t.agent === n.name);
        return h("article", { class: "card" }, h("p", { class: "ask" }, h("b", {}, n.name), " answers to ", n.user), h("p", { class: "meta" }, n.dead ? status("bad", n.dead) : status(tasks.length ? "ok" : "soft", tasks.length ? "may act" : "no running task")),
          tasks.map((t) => h("p", { class: "meta" }, "“" + t.purpose + "” on " + t.resources.join(", ") + ", until " + clock(t.not_after))),
          n.mine && !n.dead && h("div", { class: "row" },
            btn("Give a task", "main", () => ask({ title: "Task for " + n.name, fields: [{ name: "reason", label: "Purpose" }, { name: "resources", label: "Resources", options: state.access.map((r) => r.resource) }, { name: "minutes", label: "Minutes", type: "number", value: 30, min: 1, max: 1440 }, pass],
              button: "Sign task", run: (v) => api("task", { agent: n.name, ...v }).then(() => false) })),
            btn("Stop agent", "danger", () => ask({ title: "Stop " + n.name, body: [h("p", {}, "It loses the network and every open session at once. This is final: the agent needs a new enrollment afterwards.")], fields: [{ name: "reason", label: "Reason" }, pass],
              button: "Stop agent", danger: true, run: (v) => api("kill", { agent: n.name, ...v }).then(() => false) }))));
      }) : h("p", { class: "empty" }, "No agents are enrolled."),
    ];
  },
  network() {
    return [
      h("h1", {}, "Network"),
      h("p", { class: "lead" }, state.nodes.length + " enrolled nodes. Paths are as this device sees them; it connects only to peers it needs."),
      table(["Name", "Kind", "Belongs to", "Address", "Path from here"], state.nodes.map((n) => h("tr", {}, h("td", {}, h("b", {}, n.name)), h("td", {}, n.kind), h("td", {}, n.user || (n.tags || []).join(", ")), h("td", { class: "mono" }, n.address),
        h("td", {}, n.dead ? status("bad", n.dead) : n.self ? status("ok", "this device") : n.alive ? status("ok", (n.path === "direct" ? "direct" : "through a relay") + (n.rtt ? ", " + n.rtt : "")) : status("soft", n.kind === "relay" ? "relay" : "idle"))))),
      state.problems?.length > 0 && [h("h2", {}, "Ignored statements"), h("pre", {}, state.problems.join("\n"))],
    ];
  },
  audit() {
    if (!state.auditor) return [h("h1", {}, "Audit"), h("p", { class: "empty" }, "Only auditors named in the policy can read the log.")];
    if (!log) { loadAudit(); return [h("h1", {}, "Audit"), h("p", { class: "lead" }, "Checking every signature…")]; }
    if (log.error) return [h("h1", {}, "Audit"), h("p", { class: "err" }, log.error)];
    const bad = log.chains.filter((c) => c.error);
    const tone = { allow: "ok", ok: "ok", deny: "bad", error: "bad" };
    return [
      h("h1", {}, bad.length ? "The log was tampered with" : "The log is intact"),
      h("p", { class: "lead" }, bad.length ? bad.map((c) => c.node + ": " + c.error).join(". ") : log.chains.map((c) => c.node + " " + c.events).join(", ") + " events. Signatures and order were checked on this device."),
      table(["Time", "Who", "What", "Result", ""], log.events.map((e) => h("tr", {}, h("td", { class: "mono" }, clock(e.time)), h("td", {}, e.principal, e.user && e.user !== e.principal && h("div", { class: "soft" }, "for " + e.user)),
        h("td", {}, [e.action || e.type, e.resource && " on " + e.resource], e.purpose && h("div", { class: "soft" }, "task: " + e.purpose)), h("td", {}, e.outcome ? status(tone[e.outcome] || "warn", e.outcome) : h("span", { class: "soft" }, e.type)),
        h("td", {}, e.type === "session.end" && e.detail?.recording_sha256 && btn("Replay", "small", () => replay(e)))))),
    ];
  },
};

function replay(e) {
  ask({
    title: "Open recording", wide: true, body: [h("p", {}, e.principal + ", " + e.resource + ", " + new Date(e.time).toLocaleString())], fields: [{ name: "passphrase", label: "Auditor passphrase", type: "password" }], button: "Open",
    run: async (v) => {
      const r = await api("replay", { session: e.session, ...v });
      const kind = { i: "typed", o: "output", x: "command", q: "query", r: "result", e: "stderr" };
      $("form").replaceChildren(h("h1", { id: "dtitle" }, "Recording"), h("p", {}, e.principal + " on " + e.resource), h("p", { class: "meta" }, r.note),
        h("pre", { class: "frames" }, r.frames.map((f) => [h("span", { class: "t" }, f.at.toFixed(2).padStart(7) + "s " + (kind[f.kind] || f.kind).padEnd(8)), h("span", { class: "ixq".includes(f.kind) ? "i" : "" }, f.text.replace(/\n$/, "")), "\n"])),
        h("div", { class: "row" }, btn("Close", "main", () => $("dialog").close())));
      return true;
    },
  });
}

async function loadAudit() {
  try { log = await api("audit"); } catch (e) { log = { error: e.message }; }
  draw();
}

function draw() {
  if (!state) return;
  const n = state.requests.filter((r) => r.state === "waiting" && r.can_decide).length;
  $("nav").replaceChildren(...Object.entries({ requests: "Requests", access: "Access", agents: "Agents", network: "Network", audit: "Audit" }).map(([k, v]) =>
    h("button", { role: "tab", "aria-selected": String(tab === k), onclick: () => { tab = k; log = null; draw(); $("main").focus(); } }, v, k === "requests" && n > 0 && h("span", { class: "count" }, String(n)))));
  $("who").textContent = state.self + " on " + state.device;
  $("main").replaceChildren(...views[tab]().flat(9).filter(Boolean));
  document.title = n ? "(" + n + ") Lockdown" : "Lockdown";
}

async function refresh() {
  try {
    state = await api("state");
    $("banner").hidden = state.online;
    $("banner").textContent = "No control server is reachable. Access continues on the last verified state, approvals wait.";
    const now = JSON.stringify([state, tab, new Date().getMinutes()]);
    if (now !== drawn) { drawn = now; draw(); }
  } catch (e) {
    $("banner").hidden = false;
    $("banner").textContent = e.message;
  }
}
refresh();
setInterval(refresh, 2000);
