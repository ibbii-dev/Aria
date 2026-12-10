/* Aria's web app.
 *
 * No build step and no framework, deliberately: the Flutter client will talk
 * to the same endpoints, and a plain client keeps the API honest - anything
 * this app needs has to exist in the API, not in a shared language runtime.
 */

"use strict";

const state = {
  token: null,
  sessionId: null,
  file: null,       // the /info result
  history: [],      // chat turns replayed to the model
  cache: {},        // tool results, so switching views is instant
  busy: false,
  ghidra: null,     // whether decompilation is available; asked once
};

const $ = (id) => document.getElementById(id);

/* ------------------------------------------------------------------ token */
/* The CLI prints a URL carrying the token. Store it, then strip it from the
 * address bar so it does not sit in history or get shared in a screenshot. */
function loadToken() {
  const fromUrl = new URLSearchParams(location.search).get("token");
  if (fromUrl) {
    localStorage.setItem("aria_token", fromUrl);
    history.replaceState({}, "", location.pathname);
    return fromUrl;
  }
  return localStorage.getItem("aria_token");
}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers);
  if (state.token) headers["X-Aria-Token"] = state.token;
  if (options.body) headers["Content-Type"] = "application/json";

  const response = await fetch("/api" + path, Object.assign({}, options, { headers }));
  if (!response.ok) {
    let detail = response.statusText;
    try { detail = (await response.json()).detail || detail; } catch (_) {}
    if (response.status === 401) {
      localStorage.removeItem("aria_token");
      throw new Error("This device is not authorised. Open the link `aria web` printed.");
    }
    throw new Error(detail);
  }
  return response.json();
}

/* ----------------------------------------------------------------- launch */
async function openFile(path) {
  const button = $("open-btn");
  const error = $("launch-error");
  error.hidden = true;
  button.disabled = true;
  button.textContent = "Opening…";

  try {
    const opened = await api("/session", {
      method: "POST",
      body: JSON.stringify({ path }),
    });
    state.sessionId = opened.session_id;
    rememberRecent(path);

    state.file = await api(`/session/${state.sessionId}/info`);
    state.cache = { info: state.file };
    state.history = [];

    $("launch").hidden = true;
    $("workbench").hidden = false;
    $("file-name").textContent = state.file.name;
    $("file-meta").textContent = [
      state.file.format,
      state.file.architecture,
      state.file.size_human,
    ].filter((part) => part && part !== "unknown").join(" · ");

    $("messages").innerHTML = "";
    addAria(
      `Opened ${state.file.name}. Ask me anything about it, or tap through the ` +
      `file on the left. I read the file; I never run it.`
    );
    buildTree();
    showDetail("overview");
    selectPane("chat");
  } catch (exception) {
    error.textContent = exception.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
    button.textContent = "Open";
  }
}

function rememberRecent(path) {
  const recents = JSON.parse(localStorage.getItem("aria_recents") || "[]");
  const next = [path].concat(recents.filter((item) => item !== path)).slice(0, 6);
  localStorage.setItem("aria_recents", JSON.stringify(next));
}

function renderRecents() {
  const recents = JSON.parse(localStorage.getItem("aria_recents") || "[]");
  if (!recents.length) return;
  $("recents-wrap").hidden = false;
  const list = $("recents");
  list.innerHTML = "";
  recents.forEach((path) => {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.textContent = path;
    button.onclick = () => { $("path-input").value = path; openFile(path); };
    item.appendChild(button);
    list.appendChild(item);
  });
}

/* ------------------------------------------------------------------- tree */
const VIEWS = [
  { id: "overview",  label: "Overview" },
  { id: "headers",   label: "Headers" },
  { id: "sections",  label: "Sections" },
  { id: "imports",   label: "Imports" },
  { id: "exports",   label: "Exports" },
  { id: "functions", label: "Functions" },
  { id: "strings",   label: "Strings" },
];

function buildTree() {
  const tree = $("tree");
  tree.innerHTML = "";
  VIEWS.forEach((view) => {
    const group = document.createElement("div");
    group.className = "tree-group";

    const head = document.createElement("button");
    head.className = "tree-head";
    head.dataset.view = view.id;
    head.innerHTML =
      `<span class="tree-caret">▸</span>` +
      `<span class="tree-label">${view.label}</span>` +
      `<span class="tree-count" id="count-${view.id}"></span>`;
    head.onclick = () => { showDetail(view.id); selectPane("detail"); };

    group.appendChild(head);
    tree.appendChild(group);
  });
}

function markCurrent(view) {
  document.querySelectorAll(".tree-head").forEach((head) => {
    head.setAttribute("aria-current", head.dataset.view === view ? "true" : "false");
  });
}

/* ----------------------------------------------------------------- detail */
async function fetchOnce(key, path) {
  if (!state.cache[key]) state.cache[key] = await api(path);
  return state.cache[key];
}

async function showDetail(view, options = {}) {
  markCurrent(view);
  const title = $("detail-title");
  const sub = $("detail-sub");
  const body = $("detail-body");
  title.textContent = (VIEWS.find((item) => item.id === view) || {}).label || view;
  sub.textContent = "";
  body.innerHTML = `<p class="empty">Loading…</p>`;

  try {
    if (view === "overview") return renderOverview(body, sub);
    if (view === "headers")  return renderHeaders(body, sub);
    if (view === "sections") return renderSections(body, sub);
    if (view === "imports")  return renderImports(body, sub);
    if (view === "exports")  return renderExports(body, sub);
    if (view === "strings")  return renderStrings(body, sub, options.filter);
    if (view === "functions") {
      return options.function
        ? renderFunctionDetail(body, sub, options.function)
        : renderFunctions(body, sub);
    }
  } catch (exception) {
    body.innerHTML = "";
    body.appendChild(errorBox(exception.message));
  }
}

function errorBox(message) {
  const div = document.createElement("div");
  div.className = "msg-error";
  div.textContent = message;
  return div;
}

function kv(pairs) {
  const list = document.createElement("dl");
  list.className = "kv";
  pairs.forEach(([key, value]) => {
    if (value === null || value === undefined || value === "") return;
    const dt = document.createElement("dt");
    dt.textContent = key;
    const dd = document.createElement("dd");
    if (value instanceof Node) dd.appendChild(value); else dd.textContent = value;
    list.appendChild(dt);
    list.appendChild(dd);
  });
  return list;
}

/* Addresses are clickable everywhere: tap to copy. */
function addr(text) {
  const button = document.createElement("button");
  button.className = "addr";
  button.textContent = text;
  button.title = "Copy";
  button.onclick = () => {
    navigator.clipboard?.writeText(text);
    button.classList.add("copied");
    setTimeout(() => button.classList.remove("copied"), 900);
  };
  return button;
}

function table(columns, rows) {
  const element = document.createElement("table");
  element.className = "grid";
  element.innerHTML =
    "<thead><tr>" + columns.map((c) => `<th>${c}</th>`).join("") + "</tr></thead>";
  const tbody = document.createElement("tbody");
  rows.forEach((cells) => {
    const tr = document.createElement("tr");
    cells.forEach((cell) => {
      const td = document.createElement("td");
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = cell === null || cell === undefined ? "" : String(cell);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });
  element.appendChild(tbody);
  return element;
}

function noteBox(text) {
  const p = document.createElement("p");
  p.className = "note";
  p.textContent = text;
  return p;
}

function renderOverview(body, sub) {
  const info = state.file;
  sub.textContent = info.path;
  body.innerHTML = "";
  body.appendChild(kv([
    ["Format", [info.format, info.format_detail].filter(Boolean).join(" — ")],
    ["Architecture", info.architecture],
    ["Size", `${info.size_human} (${info.size_bytes} bytes)`],
    ["Entropy", `${info.entropy} — ${info.entropy_note}`],
    ["MD5", info.md5],
    ["SHA-256", info.sha256],
  ]));
  if (!info.is_executable_format) {
    body.appendChild(noteBox(
      "This is not a native executable, so there are no headers, imports or " +
      "exports to read. Strings still work."
    ));
  }
}

async function renderHeaders(body, sub) {
  const headers = await fetchOnce("headers", `/session/${state.sessionId}/headers`);
  body.innerHTML = "";
  if (headers.error) return body.appendChild(errorBox(headers.error));

  sub.textContent = headers.is_dll ? "DLL" : "EXE";
  body.appendChild(kv([
    ["Kind", headers.is_dll ? "DLL" : "EXE"],
    ["Subsystem", headers.subsystem],
    ["Compiled", headers.compile_time],
    ["Image base", addr(headers.image_base)],
    ["Entry point", addr(headers.entry_point_va)],
    ["Defences", headers.dll_characteristics.join(", ") || "none flagged"],
  ]));
  // A compile time Aria does not trust must never be shown bare.
  if (headers.compile_time_note) body.appendChild(noteBox(headers.compile_time_note));
}

async function renderSections(body, sub) {
  const headers = await fetchOnce("headers", `/session/${state.sessionId}/headers`);
  body.innerHTML = "";
  if (headers.error) return body.appendChild(errorBox(headers.error));

  sub.textContent = `${headers.section_count} sections`;
  setCount("sections", headers.section_count);
  body.appendChild(table(
    ["Name", "Address", "Virtual", "Raw", "Entropy", "Flags"],
    headers.sections.map((section) => {
      const entropy = document.createElement("span");
      entropy.textContent = section.entropy;
      // High entropy is the tell for packing - make it visible.
      if (section.entropy > 7.2) entropy.style.color = "var(--danger)";
      return [
        section.name,
        addr(section.virtual_address),
        section.virtual_size,
        section.raw_size,
        entropy,
        (section.readable ? "r" : "-") +
        (section.writable ? "w" : "-") +
        (section.executable ? "x" : "-"),
      ];
    })
  ));
}

async function renderImports(body, sub) {
  const imports = await fetchOnce("imports", `/session/${state.sessionId}/imports`);
  body.innerHTML = "";
  if (imports.error) return body.appendChild(errorBox(imports.error));

  sub.textContent = `${imports.function_count} functions · ${imports.dll_count} DLLs`;
  setCount("imports", imports.function_count);

  if (imports.capabilities?.length) {
    const panel = document.createElement("div");
    panel.className = "capabilities";
    panel.innerHTML = "<h3>What the imports suggest</h3>";
    const list = document.createElement("ul");
    imports.capabilities.forEach((capability) => {
      const item = document.createElement("li");
      item.textContent = capability;
      list.appendChild(item);
    });
    panel.appendChild(list);
    body.appendChild(panel);
  }

  const rows = [];
  imports.imports.forEach((group) => {
    group.functions.forEach((fn) => {
      rows.push([group.dll, fn.name, fn.note || ""]);
    });
  });
  if (!rows.length) {
    body.appendChild(noteBox(imports.note || "No imports."));
  } else {
    body.appendChild(table(["DLL", "Function", "Note"], rows));
  }
  if (imports.truncated_note) body.appendChild(noteBox(imports.truncated_note));
}

async function renderExports(body, sub) {
  const exports = await fetchOnce("exports", `/session/${state.sessionId}/exports`);
  body.innerHTML = "";
  if (exports.error) return body.appendChild(errorBox(exports.error));

  sub.textContent = `${exports.export_count} exports`;
  setCount("exports", exports.export_count);
  if (!exports.export_count) {
    return body.appendChild(noteBox(exports.note || "No exports."));
  }
  body.appendChild(table(
    ["Name", "Ordinal", "Address"],
    exports.exports.map((item) => [item.name, item.ordinal, addr(item.address || "-")])
  ));
  if (exports.truncated_note) body.appendChild(noteBox(exports.truncated_note));
}

async function renderStrings(body, sub, filter) {
  const query = new URLSearchParams({ min_len: "5", limit: "200" });
  if (filter) query.set("filter", filter);
  const result = await api(`/session/${state.sessionId}/strings?${query}`);

  body.innerHTML = "";
  if (result.error) return body.appendChild(errorBox(result.error));

  const search = document.createElement("input");
  search.className = "field";
  search.placeholder = "Filter strings… (e.g. password, http)";
  search.value = filter || "";
  search.style.cssText =
    "width:100%;padding:9px 12px;margin-bottom:14px;background:var(--surface);" +
    "border:1px solid var(--border);border-radius:8px;font-family:var(--mono);font-size:12px;";
  search.onkeydown = (event) => {
    if (event.key === "Enter") showDetail("strings", { filter: search.value.trim() });
  };
  body.appendChild(search);

  sub.textContent = `${result.returned} of ${result.matched} · ${result.total_found} total`;
  setCount("strings", result.total_found);

  if (!result.strings.length) {
    body.appendChild(noteBox(result.note || "Nothing matched."));
    return;
  }

  body.appendChild(table(
    ["Offset", "Enc", "Text", "Tags"],
    result.strings.map((item) => {
      const tags = document.createElement("span");
      (item.tags || []).forEach((tag) => {
        const span = document.createElement("span");
        span.className = "tag";
        span.textContent = tag;
        tags.appendChild(span);
      });
      const text = document.createElement("span");
      text.className = "mono";
      text.textContent = item.text;
      return [addr(item.offset), item.encoding === "ascii" ? "A" : "W", text, tags];
    })
  ));
  if (result.truncated_note) body.appendChild(noteBox(result.truncated_note));
}

/* ------------------------------------------------------------ decompiler */
/* Ghidra is optional. If it is not installed, say so once and plainly,
 * rather than surfacing a Java exception for every click. */
async function ghidraReady(body) {
  if (state.ghidra === null) {
    try {
      state.ghidra = await api("/ghidra/status");
    } catch (_) {
      state.ghidra = { available: false };
    }
  }
  if (state.ghidra.available) return true;

  body.innerHTML = "";
  const note = noteBox(
    "Ghidra is not configured, so decompilation is unavailable. Everything " +
    "else on this page works without it.\n\n" +
    "Install a JDK 25 or newer and Ghidra, then set ARIA_GHIDRA_PATH and " +
    "restart Aria."
  );
  note.style.whiteSpace = "pre-wrap";
  body.appendChild(note);
  return false;
}

function showLoading(body, message) {
  body.innerHTML = "";
  const line = document.createElement("div");
  line.className = "loading";
  line.textContent = message;
  body.appendChild(line);
}

async function renderFunctions(body, sub) {
  if (!(await ghidraReady(body))) return;

  showLoading(
    body,
    "Analysing with Ghidra… the first run on a file can take a minute."
  );

  const result = await api(`/session/${state.sessionId}/functions?limit=300`);
  body.innerHTML = "";
  if (result.error) return body.appendChild(errorBox(result.error));

  sub.textContent = `${result.function_count} functions`;
  setCount("functions", result.function_count);

  if (!result.functions.length) {
    return body.appendChild(noteBox("Ghidra found no functions in this file."));
  }

  const rows = result.functions.map((item) => {
    const name = document.createElement("span");
    name.textContent = item.aria_name || item.name;
    if (item.aria_name) {
      const was = document.createElement("span");
      was.style.color = "var(--faint)";
      was.textContent = `  (was ${item.name})`;
      name.appendChild(was);
    }
    const kinds = [];
    if (item.is_thunk) kinds.push("thunk");
    if (item.is_external) kinds.push("external");
    return { item, cells: [item.address, name, item.size, kinds.join(", ")] };
  });

  const element = table(["Address", "Name", "Size", ""], rows.map((r) => r.cells));
  // Make each row open that function.
  element.querySelectorAll("tbody tr").forEach((tr, index) => {
    tr.className = "row-link";
    tr.onclick = () =>
      showDetail("functions", { function: rows[index].item.address });
  });
  body.appendChild(element);

  if (result.truncated_note) body.appendChild(noteBox(result.truncated_note));
}

/* Ghidra's own names - FUN_14000105e, DAT_140002016 - and bare addresses are
 * the navigation in decompiled code. Make them clickable rather than leaving
 * the reader to copy them out by hand. */
function renderCode(code) {
  const pre = document.createElement("pre");
  pre.className = "code";
  const pattern = /\b(?:FUN|LAB|DAT|UNK|PTR)_[0-9a-fA-F]{4,}\b|\b0x[0-9a-fA-F]{4,}\b/g;

  let index = 0;
  let match;
  while ((match = pattern.exec(code)) !== null) {
    pre.appendChild(document.createTextNode(code.slice(index, match.index)));
    const token = match[0];
    const button = document.createElement("button");
    button.className = "sym";
    button.textContent = token;

    if (token.startsWith("FUN_")) {
      button.title = "Decompile this function";
      button.onclick = () => showDetail("functions", { function: token });
    } else {
      button.title = "Copy";
      button.onclick = () => {
        navigator.clipboard?.writeText(token);
        button.classList.add("copied");
        setTimeout(() => button.classList.remove("copied"), 900);
      };
    }
    pre.appendChild(button);
    index = match.index + token.length;
  }
  pre.appendChild(document.createTextNode(code.slice(index)));
  return pre;
}

async function renderFunctionDetail(body, sub, which) {
  if (!(await ghidraReady(body))) return;

  showLoading(body, `Decompiling ${which}…`);

  const result = await api(
    `/session/${state.sessionId}/decompile?function=${encodeURIComponent(which)}`
  );
  body.innerHTML = "";

  const back = document.createElement("button");
  back.className = "back";
  back.textContent = "← All functions";
  back.onclick = () => showDetail("functions");
  body.appendChild(back);

  if (result.error) return body.appendChild(errorBox(result.error));

  $("detail-title").textContent = result.aria_name || result.name;
  sub.textContent = `${result.address} · ${result.size} bytes · ${result.line_count} lines`;

  body.appendChild(renderCode(result.code));

  if (result.truncated_note) body.appendChild(noteBox(result.truncated_note));

  body.appendChild(noteBox(
    "Reconstructed by Ghidra, not original source. Names like uVar1 and " +
    "types like undefined8 are its guesses."
  ));

  // Who calls this - the other half of understanding a function.
  const heading = document.createElement("h3");
  heading.className = "section-heading";
  heading.textContent = "References to this function";
  body.appendChild(heading);

  const xrefHost = document.createElement("div");
  body.appendChild(xrefHost);
  xrefHost.innerHTML = `<p class="empty">Looking…</p>`;

  try {
    const xrefs = await api(
      `/session/${state.sessionId}/xrefs?address=${encodeURIComponent(result.address)}`
    );
    xrefHost.innerHTML = "";
    if (xrefs.error) {
      xrefHost.appendChild(errorBox(xrefs.error));
    } else if (!xrefs.references.length) {
      xrefHost.appendChild(noteBox(xrefs.note || "Nothing references this."));
    } else {
      xrefHost.appendChild(table(
        ["From", "In function", "Type"],
        xrefs.references.map((item) => [
          addr(item.from), item.in_function || "-", item.type,
        ])
      ));
    }
  } catch (exception) {
    xrefHost.innerHTML = "";
    xrefHost.appendChild(errorBox(exception.message));
  }
}

function setCount(view, value) {
  const element = $(`count-${view}`);
  if (element) element.textContent = value;
}

/* ------------------------------------------------------------------- chat */
function addYou(text) {
  const div = document.createElement("div");
  div.className = "msg msg-you";
  div.textContent = text;
  $("messages").appendChild(div);
  scrollChat();
}

function addAria(text) {
  const wrap = document.createElement("div");
  wrap.className = "msg msg-aria";
  wrap.innerHTML = `<div class="who">Aria</div>`;
  const span = document.createElement("span");
  span.textContent = text;
  wrap.appendChild(span);
  $("messages").appendChild(wrap);
  scrollChat();
  return span;
}

function scrollChat() {
  const messages = $("messages");
  messages.scrollTop = messages.scrollHeight;
}

/* Turn 0x... into a tappable address inside Aria's prose. */
function linkifyAddresses(element) {
  const text = element.textContent;
  if (!/0x[0-9a-fA-F]{4,}/.test(text)) return;
  element.textContent = "";
  let index = 0;
  text.replace(/0x[0-9a-fA-F]{4,}/g, (match, offset) => {
    element.appendChild(document.createTextNode(text.slice(index, offset)));
    element.appendChild(addr(match));
    index = offset + match.length;
    return match;
  });
  element.appendChild(document.createTextNode(text.slice(index)));
}

async function send(question) {
  if (state.busy) return;
  state.busy = true;
  $("send-btn").disabled = true;

  addYou(question);
  let target = null;
  let accumulated = "";

  try {
    const response = await fetch(`/api/session/${state.sessionId}/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aria-Token": state.token || "" },
      body: JSON.stringify({ message: question, history: state.history }),
    });
    if (!response.ok) throw new Error(`Aria could not answer (${response.status}).`);

    // Server-Sent Events, read by hand so tool activity shows as it happens.
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let split;
      while ((split = buffer.indexOf("\n\n")) !== -1) {
        const raw = buffer.slice(0, split).replace(/^data: /, "");
        buffer = buffer.slice(split + 2);
        if (!raw.trim()) continue;

        const event = JSON.parse(raw);
        if (event.type === "tool") {
          const line = document.createElement("div");
          line.className = "tool-line";
          line.textContent = describeTool(event.name, event.arguments);
          $("messages").appendChild(line);
          scrollChat();
          // Aria looked at something - our cached copy may be stale.
          delete state.cache[event.name.replace("list_", "").replace("find_", "")];
        } else if (event.type === "text") {
          if (!target) target = addAria("");
          accumulated += event.text;
          target.textContent = accumulated;
          scrollChat();
        } else if (event.type === "done") {
          if (event.refused) {
            const box = document.createElement("div");
            box.className = "msg msg-refusal";
            box.textContent = event.display_text;
            $("messages").appendChild(box);
          }
          if (target) linkifyAddresses(target);
          const usage = document.createElement("div");
          usage.className = "usage";
          usage.textContent =
            `${event.tool_calls.length} tool calls · ` +
            `${event.input_tokens} in / ${event.output_tokens} out`;
          $("messages").appendChild(usage);

          state.history.push({ role: "user", content: question });
          if (event.text) state.history.push({ role: "assistant", content: event.text });
          scrollChat();
        } else if (event.type === "error") {
          const box = document.createElement("div");
          box.className = "msg msg-error";
          box.textContent = event.message;
          $("messages").appendChild(box);
          scrollChat();
        }
      }
    }
  } catch (exception) {
    const box = document.createElement("div");
    box.className = "msg msg-error";
    box.textContent = exception.message;
    $("messages").appendChild(box);
    scrollChat();
  } finally {
    state.busy = false;
    $("send-btn").disabled = false;
  }
}

const TOOL_LABELS = {
  file_info: "identifying the file",
  pe_headers: "reading the PE headers",
  list_imports: "reading the imports",
  list_exports: "reading the exports",
  find_strings: "searching the strings",
};

function describeTool(name, args) {
  if (name === "find_strings" && args && args.filter) {
    return `searching the strings for "${args.filter}"`;
  }
  return TOOL_LABELS[name] || name;
}

/* ------------------------------------------------------------------ panes */
function selectPane(which) {
  // Only meaningful on a phone; harmless on a desktop, where all three show.
  ["file", "detail", "chat"].forEach((pane) => {
    $(`pane-${pane}`).classList.toggle("is-active", pane === which);
  });
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.setAttribute("aria-selected", tab.dataset.pane === which ? "true" : "false");
  });
}

/* ------------------------------------------------------------------- wire */
function init() {
  state.token = loadToken();
  renderRecents();

  $("open-btn").onclick = () => {
    const path = $("path-input").value.trim();
    if (path) openFile(path);
  };
  $("path-input").onkeydown = (event) => {
    if (event.key === "Enter") $("open-btn").click();
  };

  $("chat-form").onsubmit = (event) => {
    event.preventDefault();
    const input = $("chat-input");
    const question = input.value.trim();
    if (!question) return;
    input.value = "";
    send(question);
  };

  $("back-btn").onclick = () => {
    if (state.sessionId) {
      api(`/session/${state.sessionId}`, { method: "DELETE" }).catch(() => {});
    }
    state.sessionId = null;
    state.cache = {};
    $("workbench").hidden = true;
    $("launch").hidden = false;
    renderRecents();
  };

  $("menu-btn").onclick = () => { showDetail("overview"); selectPane("detail"); };

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.onclick = () => selectPane(tab.dataset.pane);
  });

  selectPane("chat");

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
}

document.addEventListener("DOMContentLoaded", init);
