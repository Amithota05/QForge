"use strict";
const $ = (id) => document.getElementById(id);
const esc = (text) =>
  String(text).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const label = (p) =>
  ({ dual: "Dual", pqc: "PQC only", classic: "Classical" })[p] || p;
const tag = (s) => `<span class="tag ${esc(s)}">${esc(label(s))}</span>`;
const stamp = (s) =>
  new Date(s).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
const hex = (buffer) =>
  Array.from(new Uint8Array(buffer), (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
const icons = [
  "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  "M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10M8 5l9 5",
  "M14 13a6 6 0 1 0-3-3L3 18v4h4v-3h3v-3zM17 7h.01",
  "M12 2l9 4v6q-1 7-9 10-8-3-9-10V6zM8 12l3 3 5-6",
  "M3 12a9 9 0 1 0 3-7L3 8m0-5v5h5m4-1v6l4 2",
];
let secret = "",
  state,
  tab = "Overview",
  timer,
  submitAction;
const tabs = document.querySelectorAll("[data-tab]");
tabs.forEach((b, i) => {
  b.insertAdjacentHTML(
    "afterbegin",
    `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[i]}"/></svg>`,
  );
  b.onclick = () => navigate(b.dataset.tab);
});
function toast(message, failed = false) {
  clearTimeout(timer);
  $("toast").classList.toggle("failed", failed);
  $("toast").textContent = message;
  $("toast").hidden = false;
  timer = setTimeout(() => ($("toast").hidden = true), 5500);
}
async function api(op, input) {
  const res = await fetch("/api/v1/" + op, {
    method: input ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + secret,
      "Content-Type": "application/json",
    },
    body: input ? JSON.stringify(input) : undefined,
    redirect: "error",
    credentials: "omit",
    signal: AbortSignal.timeout(25000),
  });
  const data = await res.json();
  if (!res.ok)
    throw Object.assign(
      new Error(
        {
          project_exists:
            "This project ID already exists. Open it or choose another name.",
          invalid_project_name:
            "Use letters, numbers, spaces, dots, hyphens or underscores. The project ID must be 1–40 characters.",
          invalid_policy: "Choose a supported signing policy.",
          invalid_version:
            "Use 1–64 characters for the version. Start with a letter or digit.",
          invalid_artifact:
            "Check the filename, byte count and SHA-512 digest.",
          version_reserved:
            "This version is already reserved for this project. Choose a new version, even if the previous request was rejected.",
          capacity_reached:
            "Workspace limit reached. Check the project, key and release limits in the operator guide.",
          unauthorized: "Invalid or expired credential.",
          state_conflict:
            "This version or key state has changed. Refresh and check the requested file and policy.",
          invalid_input: "Check the name, version, file and policy.",
          role_forbidden: "This role cannot perform that operation.",
          rate_limited: "Request limit reached. Try again in a minute.",
          verification_failed:
            "Verification failed. Check the artifact, signatures, revocation status and current policy.",
          not_found: "No matching project or release.",
          service_unavailable:
            "Vault unavailable. Check the service before retrying.",
        }[data.error] ||
          data.error ||
          "Request failed",
      ),
      { code: data.error },
    );
  return data;
}
$("credential").onchange = async () => {
  const f = $("credential").files[0];
  if (!f) return;
  if (f.size > 128) {
    $("loginError").textContent = "Choose a QForge credential file.";
    $("credential").value = "";
    return;
  }
  $("token").value = (await f.text()).trim();
  $("credential").value = "";
};
$("access").onsubmit = async (event) => {
  event.preventDefault();
  secret = $("token").value.trim();
  $("loginError").textContent = "";
  try {
    if (!/^qf_[0-9a-f]{64}$/.test(secret))
      throw Error("Choose a valid QForge credential.");
    state = await api("state");
    $("access").reset();
    $("login").hidden = true;
    $("shell").hidden = false;
    $("org").textContent = state.org;
    $("role").textContent = state.role;
    navigate("Overview");
  } catch (e) {
    secret = "";
    $("loginError").textContent = e.message;
  }
};
$("exit").onclick = () => location.reload();
$("reload").onclick = () => refresh().catch((e) => toast(e.message, true));
let refreshNumber = 0;
async function refresh() {
  const current = ++refreshNumber;
  const next = await api("state");
  if (current !== refreshNumber) return;
  state = next;
  render();
}
function navigate(next) {
  tab = next;
  render();
  window.scrollTo(0, 0);
}
function save(text, name) {
  const url = URL.createObjectURL(
    new Blob([text], { type: "application/octet-stream" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 15000);
}
function table(headers, rows, empty) {
  if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
  return `<div class="table"><table><thead><tr>${headers.map((x) => `<th>${esc(x)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell, i) => `<td data-label="${esc(headers[i])}"><div>${cell}</div></td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function card(title, content, extras = "") {
  return `<section class="card"><div class="row split pad"><h2>${esc(title)}</h2>${extras}</div>${content}</section>`;
}
function button(action, label, i = "", danger = false) {
  return `<button data-op="${action}" data-index="${i}" class="${danger ? "danger" : ""}">${esc(label)}</button>`;
}
function findProject(id) {
  return state.projects.find((x) => x.project === id);
}
function releaseStatus(r) {
  if (r.phase !== "signed") return r.phase;
  const m = r.manifest,
    p = findProject(m.project);
  if (p.keys[m.epoch - 1].phase === "revoked") return "revoked";
  return p.policy === m.policy ? "signed" : "blocked";
}
function releases(items) {
  return table(
    ["Artifact / version", "Project", "Policy", "Status", "Actions"],
    items.map((r) => {
      const m = r.manifest,
        index = state.releases.indexOf(r),
        s = releaseStatus(r);
      let actions = button("details", "Details", index);
      if (s === "pending" && state.role === "approver")
        actions += button("approve", "Review", index);
      if (["signed", "blocked"].includes(s))
        actions += button("fetch", "Bundle ↓", index);
      return [
        `<b>${esc(m.file.name)}</b><small>${esc(m.version)}</small>`,
        esc(m.project),
        tag(m.policy),
        tag(s),
        `<div class="row">${actions}</div>`,
      ];
    }),
    "No matching releases.",
  );
}
function projectList() {
  if (!state.projects.length)
    return `<section class="note"><p>${state.role === "admin" ? "Choose New project to register your first build." : "An admin must create a project first. Switch credential or refresh once it is ready."}</p></section>`;
  return card(
    "Projects",
    table(
      ["Project ID", "Policy", "Current key", "Actions"],
      state.projects.map((p, i) => [
        `<b>${esc(p.project)}</b>`,
        tag(p.policy),
        "#" + p.keys.at(-1).epoch,
        `<div class="row">${button("open", "View keys", i)}${state.role === "developer" ? button("propose", "Request signing", i) : ""}</div>`,
      ]),
      "",
    ),
  );
}
function overview() {
  const projects = state.projects,
    count = projects.length;
  const num = (p) => projects.filter((x) => x.policy === p).length;
  const ready = count - num("classic"),
    signed = state.releases.filter((x) => releaseStatus(x) === "signed").length;
  const cards = [
    [
      "PQC adoption",
      count ? Math.round((100 * ready) / count) + "%" : "—",
      "Projects using ML-DSA",
    ],
    ["Projects", count, "Registered for signing"],
    ["Signed releases", signed, "Within current policy"],
    [
      "Awaiting review",
      state.releases.filter((r) => r.phase === "pending").length,
      "Pending approval",
    ],
  ];
  return (
    `<div class="tiles">${cards.map(([title, v, text]) => `<div class="card tile"><p>${title}</p><strong>${v}</strong><small>${text}</small></div>`).join("")}</div>
 ${projectList()}
 <div class="columns">
 <section class="card pad flow"><h2>Release workflow</h2>
 <b>01 &nbsp; Register a project</b><p>An admin selects the signing policy and creates the first key pair for each algorithm.</p>
 <b>02 &nbsp; Submit an artifact</b><p>A developer selects a file. Only its name, size and SHA-512 digest leave the browser.</p>
 <b>03 &nbsp; Approve and sign</b><p>An approver checks a separate copy before QForge signs. Download the bundle from Releases.</p></section>
 <section class="card pad"><h2>Policy coverage</h2><p>${ready} of ${count} projects use post-quantum signatures.</p>
 <progress max="${count || 1}" value="${ready}" aria-label="PQC adoption"></progress>
 ${["dual", "pqc", "classic"].map((p) => `<div class="line">${tag(p)}<b>${num(p)}</b></div>`).join("")}
 </section></div>` +
    card(
      "Recent releases",
      releases(state.releases.slice(0, 6)),
      button("all", "View all →"),
    )
  );
}
function keys() {
  const rows = state.projects.flatMap((p, i) =>
    p.keys
      .slice()
      .reverse()
      .map((k) => {
        const ref = i + "-" + k.epoch;
        let a =
          k.phase !== "revoked" ? button("trust", "Trust file ↓", ref) : "";
        if (state.role === "admin") {
          if (k.phase === "active")
            a +=
              button("rotate", "Rotate", ref) + button("policy", "Policy", ref);
          if (k.phase !== "revoked") a += button("revoke", "Revoke", ref, true);
        }
        return [
          `<b>${esc(p.project)}</b><small>${esc(stamp(k.created))}</small>`,
          "#" + k.epoch,
          k.phase === "active" ? tag(p.policy) : "—",
          tag(k.phase),
          `<div class="row">${a}</div>`,
        ];
      }),
  );
  return (
    `<section class="note"><p>Export trust files through a protected channel. Retired keys can verify historical releases. Online verification rejects revoked keys and policy mismatches.</p></section>` +
    card(
      "Signing keys",
      table(
        ["Project / created", "Epoch", "Policy", "State", "Actions"],
        rows,
        "An admin can create the first project.",
      ),
      button("cbom", "Export CBOM ↓") + button("inventory", "Public keys ↓"),
    )
  );
}
function audit() {
  return card(
    "Latest 50 events",
    table(
      ["Sequence", "Time", "Actor", "Operation", "Subject"],
      [...state.events]
        .reverse()
        .map((e) => [
          e.seq,
          esc(stamp(e.time)),
          esc(e.actor),
          esc(e.action),
          `<code>${esc(e.subject)}</code>`,
        ]),
      "No events.",
    ),
    button("export", "Export audit ↓"),
  );
}
const fileInput = (title = "Artifact", name = "artifact") =>
  `<label>${esc(title)}<input type="file" name="${name}" required></label>`;
const projectInput = () =>
  `<label>Project<select name="project" required>${state.projects.map((p) => `<option value="${esc(p.project)}">${esc(p.project)} · ${esc(label(p.policy))} · #${p.keys.at(-1).epoch}</option>`).join("")}</select></label>`;
const versionInput = `<label>Release version<input name="version" required placeholder="v1.0.0"></label>`;
function policyInput(selected = "dual") {
  return `<label>Signing policy<select name="policy">${["dual", "pqc", "classic"].map((p, i) => `<option value="${p}" ${p === selected ? "selected" : ""}>${["Dual · Ed25519 + ML-DSA-65", "PQC only · ML-DSA-65", "Classical only · Ed25519"][i]}</option>`).join("")}</select></label>`;
}
function versionValue(data) {
  const version = data.get("version").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version))
    throw Error(
      "Version must start with a letter or digit. Use up to 64 letters, digits, dots, underscores, plus signs or hyphens.",
    );
  return version;
}
async function hash(f) {
  if (
    !f ||
    !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/.test(f.name) ||
    f.name.endsWith(".")
  )
    throw Error(
      "Use a filename of up to 128 characters starting with a letter or digit. Replace spaces with hyphens. Only letters, digits, dots, underscores, plus signs and hyphens are allowed. Do not end with a dot.",
    );
  if (f.size > 64 * 1024 * 1024)
    throw Error("Use the streaming CLI for files larger than 64 MiB.");
  if (!crypto.subtle)
    throw Error("Use localhost or HTTPS for browser hashing.");
  return {
    name: f.name,
    size: f.size,
    sha512: hex(await crypto.subtle.digest("SHA-512", await f.arrayBuffer())),
  };
}
function verify() {
  if (!state.projects.length) return projectList();
  return `<section class="card pad"><form id="verifyForm"><h2>Check a release against the live registry</h2><p>QForge checks the artifact and bundle against the approved release, active policy and revocation state.</p>
 ${projectInput()}${versionInput}${fileInput()}${fileInput("Signature bundle (.qfs)", "bundle")}
 <br><button class="primary">Verify release</button><div role="status" class="verdict" id="verdict"></div></form></section>`;
}
async function check(event) {
  event.preventDefault();
  const f = new FormData(event.currentTarget),
    v = $("verdict");
  const btn = event.currentTarget.querySelector("button");
  btn.disabled = true;
  const controls = Array.from(
    event.currentTarget.querySelectorAll("input,select"),
  );
  controls.forEach((el) => (el.disabled = true));
  v.className = "verdict";
  v.textContent = "Checking…";
  try {
    if (f.get("bundle").size > 16384) throw Error("Bundle is too large.");
    const p = findProject(f.get("project"));
    const result = await api("check", {
      project: p.project,
      version: versionValue(f),
      policy: p.policy,
      bundle: await f.get("bundle").text(),
      file: await hash(f.get("artifact")),
    });
    v.textContent =
      "Verified · " +
      p.project +
      " · " +
      versionValue(f) +
      " · epoch " +
      result.epoch;
  } catch (e) {
    v.classList.add("error");
    v.textContent = "Not verified. " + e.message;
  } finally {
    btn.disabled = false;
    controls.forEach((el) => (el.disabled = false));
    // Refresh the audit and counters without clearing the verification form.
    const n = ++refreshNumber;
    api("state")
      .then((next) => {
        if (n === refreshNumber) {
          state = next;
          if (tab !== "Verify") render();
        }
      })
      .catch(() =>
        toast("Refresh the audit log to see the latest check.", true),
      );
  }
}
function render() {
  tabs.forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $("title").textContent =
    {
      Overview: "Release overview",
      Keys: "Keys & policies",
      Audit: "Audit log",
      Verify: "Verify a release",
    }[tab] || tab;
  $("crumb").textContent = state.org.toUpperCase() + " / SIGNING CONSOLE";
  const start = $("start");
  start.hidden = false;
  if (state.role === "admin") {
    start.textContent = "+ New project";
    start.onclick = create;
  } else if (state.role === "developer" && state.projects.length) {
    start.textContent = "+ Request signing";
    start.onclick = () => request();
  } else start.hidden = true;
  const page = $("page");
  if (tab === "Releases") {
    page.innerHTML = card(
      "All releases",
      '<div id="results"></div>',
      `<div class="row toolbar"><input type="search" id="filter" placeholder="Find artifact or project…" aria-label="Filter releases"><select id="phase" aria-label="Status"><option value="">All states</option>${["signed", "pending", "stale", "rejected", "revoked", "blocked"].map((x) => `<option>${x}</option>`).join("")}</select></div>`,
    );
    const filter = () => {
      $("results").innerHTML = releases(
        state.releases.filter((r) => {
          const m = r.manifest;
          return (
            (!$("phase").value || $("phase").value === releaseStatus(r)) &&
            [m.file.name, m.project, m.version]
              .join(" ")
              .toLowerCase()
              .includes($("filter").value.toLowerCase())
          );
        }),
      );
    };
    $("filter").oninput = filter;
    $("phase").onchange = filter;
    filter();
  } else
    page.innerHTML = {
      Overview: overview,
      Keys: keys,
      Verify: verify,
      Audit: audit,
    }[tab]();
  if (tab === "Verify" && $("verifyForm")) {
    $("verifyForm").onsubmit = check;
    $("verifyForm").oninput = () => {
      $("verdict").textContent = "";
    };
  }
}

function modal(title, fields, action, fn, danger = false) {
  $("modalTitle").textContent = title;
  $("fields").innerHTML = fields;
  $("formError").textContent = "";
  $("submit").disabled = false;
  $("submit").textContent = action;
  $("submit").classList.toggle("danger", danger);
  submitAction = fn;
  if (!$("dialog").open) $("dialog").showModal();
  $("fields").querySelector("input,select")?.focus();
}
$("close").onclick = () => $("dialog").close();
let submitting = false;
$("dialog").oncancel = (e) => {
  if (submitting) e.preventDefault();
};
$("form").oninput = () => {
  $("formError").textContent = "";
};
$("form").onsubmit = async (event) => {
  event.preventDefault();
  if (submitting || $("submit").disabled) return;
  const form = event.currentTarget,
    data = new FormData(form);
  const controls = Array.from(form.elements).filter((el) => !el.disabled);
  submitting = true;
  controls.forEach((el) => (el.disabled = true));
  $("formError").textContent = "";
  try {
    const result = await submitAction(data);
    if (result) {
      const msg = result.project
        ? `Created ${result.project}. Switch to a developer credential to request signing.`
        : result.status.replaceAll("-", " ");
      try {
        await refresh();
      } catch {
        toast(msg + " Refresh to see the updated workspace.", true);
        return $("dialog").close();
      }
      if (result.project) navigate("Overview");
      toast(msg);
    }
    $("dialog").close();
  } catch (e) {
    if (e.code === "project_exists") {
      try {
        await refresh();
      } catch {
        toast("Refresh to load the existing project.", true);
      }
    }
    $("formError").textContent = e.message;
  } finally {
    submitting = false;
    controls.forEach((el) => (el.disabled = false));
    if ($("dialog").open && $("newName")) previewProject();
  }
};

function newProjectID(value) {
  if (value.length > 120 || !/^[a-zA-Z0-9._ -]+$/.test(value))
    throw Error(
      "Use up to 120 English letters, numbers, spaces, dots, hyphens or underscores.",
    );
  let id = value.trim().toLowerCase();
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(id)) {
    id = id.replace(/[ ._]+/g, "-").replace(/^-+|-+$/g, "");
    if (/^[0-9]/.test(id)) id = "p-" + id;
  }
  if (!id) throw Error("Include at least one letter or number.");
  if (id.length > 40)
    throw Error(
      `Project ID is ${id.length} characters. Shorten it to 40 or fewer.`,
    );
  return id;
}

function previewProject() {
  const value = $("newName").value;
  $("existing").hidden = true;
  $("submit").disabled = true;
  $("preview").textContent = "";
  $("nameIssue").textContent = "";
  if (!value) return;
  try {
    const id = newProjectID(value);
    $("preview").textContent = "Project ID · " + id;
    if (findProject(id)) {
      $("existing").hidden = false;
      $("nameIssue").textContent =
        "This project already exists. Choose another name or view its keys.";
      $("existing").onclick = () => {
        $("dialog").close();
        openKeys(id);
      };
    } else $("submit").disabled = false;
  } catch (e) {
    $("nameIssue").textContent = e.message;
  }
}
function openKeys(id) {
  navigate("Keys");
  const target = Array.from($("page").querySelectorAll("td b")).find(
    (el) => el.textContent === id,
  );
  if (target) {
    const row = target.closest("tr");
    row.classList.add("highlight");
    row.scrollIntoView({ block: "center" });
  }
}
function create() {
  modal(
    "New project",
    `<label>Project name<input id="newName" required autocomplete="off" name="project" placeholder="Relay LLM Gateway" aria-describedby="nameHelp preview nameIssue"></label>
 <small id="nameHelp">The generated ID is used for signing and cannot be renamed.</small>
 <div id="preview" aria-live="polite"></div>
 <div class="error" id="nameIssue" role="alert"></div>
 <button type="button" id="existing" hidden>Open existing project</button>${policyInput()}`,
    "Create project",
    (data) =>
      api("create", {
        project: newProjectID(data.get("project")),
        policy: data.get("policy"),
      }),
  );
  $("newName").oninput = previewProject;
  previewProject();
}
function request(selected) {
  if (!state.projects.length) return;
  modal(
    "Request signing",
    `<p>Choose a build. Each version can be submitted once.</p>${projectInput()}${versionInput}${fileInput()}`,
    "Send for review",
    async (data) => {
      const p = findProject(data.get("project")),
        version = versionValue(data);
      if (
        state.releases.some(
          (r) =>
            r.manifest.project === p.project && r.manifest.version === version,
        )
      )
        throw Error(
          `Version ${version} is already reserved for ${p.project}. Use a new version.`,
        );
      return api("request", {
        project: p.project,
        version,
        epoch: p.keys.at(-1).epoch,
        policy: p.policy,
        file: await hash(data.get("artifact")),
      });
    },
  );
  if (selected) $("fields").querySelector("select").value = selected;
}
function details(r, review) {
  const m = r.manifest;
  const fields = `<p>${esc(m.project)} / ${esc(m.version)} · epoch ${m.epoch} · ${esc(label(m.policy))}</p>
 <b>${esc(m.file.name)}</b> · ${m.file.size} bytes<p>Submitted ${esc(stamp(r.requested))}</p><p>SHA-512</p><code>${esc(m.file.sha512)}</code>`;
  if (!review) return modal("Release details", fields, "Done", () => null);
  modal(
    "Review release",
    fields +
      `<p>Check an independently obtained build before signing.</p>${fileInput("Your copy of the artifact")}<br>${button("reject", "Reject instead", "", true)}`,
    "Approve & sign",
    async (data) => {
      const file = await hash(data.get("artifact"));
      if (
        file.name !== m.file.name ||
        file.size !== m.file.size ||
        file.sha512 !== m.file.sha512
      )
        throw Error("The file does not match the request.");
      return api("approve", {
        project: m.project,
        version: m.version,
        policy: m.policy,
        epoch: m.epoch,
        file,
      });
    },
  );
  $("fields").querySelector("button").type = "button";
  $("fields").querySelector("button").onclick = () =>
    modal(
      "Reject release?",
      fields + "<p>This version will remain reserved.</p>",
      "Reject release",
      () => api("reject", { project: m.project, version: m.version }),
      true,
    );
}
async function operate(op, index) {
  if (op === "open") return openKeys(state.projects[Number(index)].project);
  if (op === "propose") return request(state.projects[Number(index)].project);
  if (op === "all") return navigate("Releases");
  if (op === "export")
    return save(
      JSON.stringify(await api("audit"), null, 2),
      "qforge-audit.json",
    );
  if (op === "cbom")
    return save(JSON.stringify(await api("cbom"), null, 2), "qforge.cdx.json");
  if (op === "inventory") {
    const inventory = state.projects.map((p) => ({
      project: p.project,
      currentPolicy: p.policy,
      keys: p.keys.map((k) => ({
        epoch: k.epoch,
        status: k.phase,
        created: k.created,
        publicKeys: [
          { algorithm: "ML-DSA-65", spki: k.mlDsa65 },
          { algorithm: "Ed25519", spki: k.ed25519 },
        ],
      })),
    }));
    return save(
      JSON.stringify(
        { format: "qforge-inventory-v1", org: state.org, inventory },
        null,
        2,
      ),
      "qforge-inventory.json",
    );
  }
  if (["details", "approve", "fetch"].includes(op)) {
    const r = state.releases[Number(index)],
      m = r.manifest;
    if (op !== "fetch") return details(r, op === "approve");
    const result = await api("fetch", {
      project: m.project,
      version: m.version,
    });
    return save(result.bundle, m.project + "-" + m.version + ".qfs");
  }
  const [i, epoch] = index.split("-").map(Number),
    p = state.projects[i],
    data = { project: p.project, epoch };
  if (op === "trust") {
    const result = await api("trust", data);
    return save(result.trust, p.project + "-" + epoch + ".qft");
  }
  const text = {
    rotate:
      "The current key will retire. Existing signatures can still verify. Pending requests become stale.",
    policy:
      "A new epoch starts. Releases under a different policy will fail online checks. Pending requests become stale.",
    revoke:
      "This permanently blocks online verification for this key. Revoking the active key also rotates it when capacity allows. Update offline trust stores separately.",
  }[op];
  const title = {
    rotate: "Rotate key",
    policy: "Change policy",
    revoke: "Revoke key",
  }[op];
  modal(
    title,
    `<p>${esc(text)}</p>${op === "policy" ? policyInput(p.policy) : ""}<label>Type ${esc(p.project)} to confirm epoch ${epoch}<input required name="confirm"></label>`,
    title,
    (form) => {
      if (form.get("confirm").trim() !== p.project)
        throw Error("Project name does not match.");
      if (op === "policy") {
        if (form.get("policy") === p.policy)
          throw Error(
            "Choose a different signing policy or close this dialog.",
          );
        data.policy = form.get("policy");
      }
      return api(op, data);
    },
    op === "revoke",
  );
}
$("page").onclick = (e) => {
  const b = e.target.closest("button[data-op]");
  if (b)
    operate(b.dataset.op, b.dataset.index).catch((err) =>
      toast(err.message, true),
    );
};
