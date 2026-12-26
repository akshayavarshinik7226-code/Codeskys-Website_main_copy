/* Project console pages backed by kova/projectdata.py: Data & storage (#/projects/<slug>/storage) and Reviews
   (#/projects/<slug>/reviews), plus the data table every console section uses (search, filters, sortable columns,
   pagination, expandable rows). Every number shown comes from the API; when the server has no data for something,
   the page says so instead of drawing a placeholder. */
(function () {
  "use strict";
  const K = window.Codeskys;
  const { el, esc, svg, timeAgo, dateTime, duration, toast } = K;
  const size = (b) => b == null ? "—" : b >= 1073741824 ? (b / 1073741824).toFixed(2) + " GB" : b >= 1048576 ? (b / 1048576).toFixed(2) + " MB" : b >= 1024 ? (b / 1024).toFixed(1) + " KB" : b + " B";
  const num = (n) => n == null ? "—" : Number(n).toLocaleString();
  const SEV = ["critical", "high", "medium", "low", "info"];
  const SEV_TONE = { critical: "bad", high: "bad", medium: "warn", low: "info", info: "" };
  const sevBadge = (s) => "<span class='badge " + SEV_TONE[s] + " sev-" + s + "'>" + esc(s) + "</span>";

  // ------------------------------------------------------------------ data table
  // columns: [{ key, label, render(row) -> html, sort(row) -> value, cls, width }]
  // filters: [{ key, label, options: [[value, label]], match(row, value) }]
  function dataTable({ columns, rows, searchText, filters = [], pageSize = 25, expand, empty = "Nothing to show.", initialSort, toolbar }) {
    const wrap = el("div", "dt");
    const bar = el("div", "dt-bar");
    const q = el("input", "input dt-search"); q.type = "search"; q.placeholder = "Search"; q.setAttribute("aria-label", "Search");
    if (searchText) bar.append(q);
    const fsel = filters.map((f) => {
      const s = el("select", "input dt-filter"); s.setAttribute("aria-label", f.label);
      s.innerHTML = "<option value=''>" + esc(f.label) + ": all</option>" + f.options.map(([v, l]) => "<option value='" + esc(v) + "'>" + esc(l) + "</option>").join("");
      bar.append(s); return s;
    });
    const count = el("span", "muted small dt-count"); bar.append(el("span", "spacer"), count);
    if (toolbar) bar.append(toolbar);
    const scroller = el("div", "dt-scroll");
    const table = el("table", "table dt-table");
    const pager = el("div", "dt-pager");
    scroller.append(table); wrap.append(bar, scroller, pager);
    let sort = initialSort || null, page = 0;
    const open = new Set();

    function visible() {
      const term = q.value.trim().toLowerCase();
      let out = rows.filter((r) => (!term || searchText(r).toLowerCase().includes(term)) &&
        filters.every((f, i) => !fsel[i].value || f.match(r, fsel[i].value)));
      if (sort) {
        const col = columns.find((c) => c.key === sort.key);
        const val = col.sort || ((r) => r[col.key]);
        out = out.slice().sort((a, b) => { const x = val(a), y = val(b); const c = x == null ? 1 : y == null ? -1 : x < y ? -1 : x > y ? 1 : 0; return sort.dir * c; });
      }
      return out;
    }
    function draw() {
      const list = visible();
      const pages = Math.max(1, Math.ceil(list.length / pageSize));
      page = Math.min(page, pages - 1);
      const slice = list.slice(page * pageSize, (page + 1) * pageSize);
      count.textContent = list.length === rows.length ? num(rows.length) + " item" + (rows.length === 1 ? "" : "s") : num(list.length) + " of " + num(rows.length);
      table.innerHTML = "";
      const head = el("tr");
      if (expand) head.append(el("th", "dt-x"));
      columns.forEach((c) => {
        const th = el("th", (c.cls || "") + (c.sortable === false ? "" : " dt-sort"), esc(c.label) + (sort && sort.key === c.key ? (sort.dir > 0 ? " ▲" : " ▼") : ""));
        if (c.width) th.style.width = c.width;
        if (c.sortable !== false) { th.tabIndex = 0; th.setAttribute("role", "button");
          th.onclick = th.onkeydown = (e) => { if (e.type === "keydown" && e.key !== "Enter") return; sort = sort && sort.key === c.key ? { key: c.key, dir: -sort.dir } : { key: c.key, dir: 1 }; draw(); }; }
        head.append(th);
      });
      const thead = el("thead"); thead.append(head); table.append(thead);
      const tb = el("tbody");
      if (!slice.length) { const tr = el("tr"); const td = el("td", "muted dt-empty", esc(empty)); td.colSpan = columns.length + (expand ? 1 : 0); tr.append(td); tb.append(tr); }
      slice.forEach((r, i) => {
        const id = page * pageSize + i + ":" + JSON.stringify(columns.map((c) => r[c.key])).slice(0, 200);
        const tr = el("tr", expand ? "click" : "");
        if (expand) { const x = el("td", "dt-x", svg("chevron", "sm")); if (open.has(id)) x.classList.add("on"); tr.append(x); }
        columns.forEach((c) => tr.append(el("td", c.cls || "", c.render ? c.render(r) : esc(r[c.key] == null ? "—" : r[c.key]))));
        tb.append(tr);
        if (expand) {
          tr.onclick = (e) => { if (e.target.closest("a,button")) return; open.has(id) ? open.delete(id) : open.add(id); draw(); };
          if (open.has(id)) { const dr = el("tr", "dt-detail"); const td = el("td"); td.colSpan = columns.length + 1; td.append(expand(r)); dr.append(td); tb.append(dr); }
        }
      });
      table.append(tb);
      pager.innerHTML = "";
      if (pages > 1) {
        const prev = K.btn("Previous", { cls: "ghost sm", onClick: () => { page--; draw(); } }); prev.disabled = page === 0;
        const next = K.btn("Next", { cls: "ghost sm", onClick: () => { page++; draw(); } }); next.disabled = page >= pages - 1;
        pager.append(prev, el("span", "muted small", "Page " + (page + 1) + " of " + pages), next);
      }
    }
    q.oninput = () => { page = 0; draw(); };
    fsel.forEach((s) => (s.onchange = () => { page = 0; draw(); }));
    draw();
    wrap.redraw = (newRows) => { rows = newRows; draw(); };
    return wrap;
  }
  K.dataTable = dataTable;

  function tabs(slug, page, current, list) {
    const t = el("div", "tabs console-tabs");
    list.forEach(([k, label]) => { const a = el("a", k === current ? "on" : "", esc(label)); a.href = "#/projects/" + slug + "/" + page + (k ? "?tab=" + k : ""); t.append(a); });
    return t;
  }
  const kpis = (items) => { const k = el("div", "mc-kpis"); items.forEach(([l, v, f, tone]) => k.append(el("div", "mc-kpi " + (tone || ""), "<span>" + esc(l) + "</span><b>" + esc(v) + "</b><small>" + esc(f || "") + "</small>"))); return k; };
  const panel = (title, sub) => { const c = el("div", "card"); c.append(el("div", "card-head", "<div><h3>" + esc(title) + "</h3>" + (sub ? "<p>" + esc(sub) + "</p>" : "") + "</div><div class='actions'></div>")); return c; };
  const unavailable = (msg) => el("div", "callout info", svg("info") + "<div>" + esc(msg) + "</div>");

  // ------------------------------------------------------------------ Data & storage
  const STORAGE_TABS = [["", "Overview"], ["files", "Files"], ["datasets", "Datasets"], ["volumes", "Persistent volumes"], ["objects", "Object storage"], ["databases", "Databases"]];

  function historyChart(history) {
    // Cumulative bytes stored after each deployment (real archive sizes, oldest first).
    if (history.length < 2) return null;
    const w = 640, h = 140, pad = 28, max = Math.max(...history.map((x) => x.cumulative_bytes)) || 1;
    const step = (w - pad * 2) / (history.length - 1);
    const pts = history.map((x, i) => [pad + i * step, h - pad - (x.cumulative_bytes / max) * (h - pad * 2)]);
    const svgEl = "<svg class='st-chart' viewBox='0 0 " + w + " " + h + "' role='img' aria-label='Storage after each deployment'>" +
      "<polyline fill='none' stroke='currentColor' stroke-width='2' points='" + pts.map((p) => p.join(",")).join(" ") + "'/>" +
      pts.map((p, i) => "<circle cx='" + p[0] + "' cy='" + p[1] + "' r='3' fill='currentColor'><title>#" + history[i].deployment + " · " + size(history[i].cumulative_bytes) + "</title></circle>").join("") +
      "<text x='" + pad + "' y='" + (h - 6) + "' class='st-axis'>#" + history[0].deployment + "</text>" +
      "<text x='" + (w - pad) + "' y='" + (h - 6) + "' text-anchor='end' class='st-axis'>#" + history[history.length - 1].deployment + "</text>" +
      "<text x='4' y='" + (pad - 8) + "' class='st-axis'>" + size(max) + "</text></svg>";
    return el("div", "card-pad", svgEl);
  }

  async function storageOverview(p, body) {
    const o = await Api.get("/api/projects/" + p.slug + "/storage/overview");
    const d = o.disk;
    body.append(kpis([
      ["Project storage", size(o.project.used_bytes), o.project.archives + " source snapshot" + (o.project.archives === 1 ? "" : "s") + (o.project.site_files ? " · " + num(o.project.site_files) + " published files" : "")],
      ["Deployed source", o.source.files ? num(o.source.files) + " files" : "—", o.source.files ? num(o.source.directories) + " directories · " + size(o.source.unpacked_bytes) + " unpacked" : "no snapshot"],
      ["Upload limit used", o.limits.upload_used_pct == null ? "—" : o.limits.upload_used_pct + "%", "of " + size(o.limits.upload_bytes) + " · max " + num(o.limits.upload_files) + " files", o.limits.upload_used_pct > 80 ? "warn" : ""],
      ["Server disk", d ? d.used_pct + "% used" : "—", d ? size(d.free_bytes) + " free of " + size(d.total_bytes) : "not readable", d && d.used_pct > 90 ? "bad" : d && d.used_pct > 80 ? "warn" : ""],
    ]));
    if (!o.available) body.append(unavailable(o.reason));
    if (o.history.length) {
      const c = panel("Storage growth", "Source snapshot size kept after each deployment (cumulative).");
      const ch = historyChart(o.history);
      if (ch) c.append(ch); else c.append(el("div", "card-pad muted small", "One deployment so far: growth appears after the next one."));
      body.append(c);
    }
    const c = panel("Stored artifacts", "Source snapshots kept per deployment (newest 5). They are removed when the deployment expires or the project is deleted.");
    c.append(dataTable({
      rows: o.artifacts, empty: "No artifacts are stored for this project.",
      columns: [
        { key: "deployment", label: "Deployment", render: (r) => "<a class='link' href='#/projects/" + esc(p.slug) + "/deployments/" + r.id + "'>#" + r.deployment + "</a>" },
        { key: "status", label: "Status", render: (r) => K.statusChip(r.status) },
        { key: "target", label: "Target" },
        { key: "at", label: "Stored", render: (r) => esc(dateTime(r.at)) },
        { key: "bytes", label: "Size", render: (r) => esc(size(r.bytes)), cls: "num" },
        { key: "sha1", label: "SHA-1 (as uploaded)", render: (r) => "<code class='small'>" + esc((r.sha1 || "—").slice(0, 16)) + "</code>", sortable: false },
      ],
    }));
    body.append(c);
  }

  function fileExplorer(p, data) {
    const wrap = el("div", "stack");
    const files = data.files;
    const dirs = new Map();                // folder -> {files, bytes}
    files.forEach((f) => { const parts = f.path.split("/"); for (let i = 1; i < parts.length; i++) { const d = parts.slice(0, i).join("/"); const e = dirs.get(d) || { files: 0, bytes: 0 }; e.files++; e.bytes += f.bytes; dirs.set(d, e); } });
    let cwd = "";
    const crumbs = el("div", "row wrap fx-crumbs");
    const verifyOut = el("div");
    const verify = data.can_download ? K.btn("Verify integrity", { cls: "ghost sm", icon: "check", onClick: async () => {
      K.spin(verify, "Verifying…");
      try {
        const v = await Api.post("/api/projects/" + p.slug + "/storage/files/verify");
        verifyOut.innerHTML = "";
        const ok = v.archive_ok && v.matches_upload !== false;
        verifyOut.append(el("div", "callout " + (ok ? "info" : "bad"), svg(ok ? "check" : "alert") + "<div><b>" + (ok ? "Intact." : "Integrity problem.") + "</b> " +
          num(v.members_checked) + " members re-checked against their CRC-32" + (v.first_bad_member ? "; first damaged: <code>" + esc(v.first_bad_member) + "</code>" : "") +
          ". SHA-1 <code>" + esc(v.sha1.slice(0, 16)) + "…</code> " + (v.matches_upload === true ? "matches the digest recorded at upload" : v.matches_upload === false ? "<b>differs from</b> the digest recorded at upload" : "(no digest was recorded for this deployment)") +
          " · " + esc(duration(v.duration_ms)) + "</div>"));
      } catch (e) { toast(e.message, "error"); }
      K.unspin(verify);
    } }) : null;
    const listHost = el("div");
    const kinds = [...new Set(files.map((f) => f.kind))].sort();
    function rowsFor() {
      const prefix = cwd ? cwd + "/" : "";
      const sub = new Map();
      const out = [];
      files.forEach((f) => {
        if (!f.path.startsWith(prefix)) return;
        const rest = f.path.slice(prefix.length);
        if (rest.includes("/")) { const name = rest.split("/")[0]; if (!sub.has(name)) { const s = dirs.get(prefix + name); sub.set(name, true); out.push({ dir: true, name, path: prefix + name, kind: "folder", bytes: s.bytes, files: s.files }); } }
        else out.push({ ...f, name: rest });
      });
      return out;
    }
    const table = dataTable({
      rows: rowsFor(), pageSize: 50, empty: "This folder is empty.",
      searchText: (r) => r.path,
      filters: [{ key: "kind", label: "Type", options: [["folder", "folder"], ...kinds.map((k) => [k, k])], match: (r, v) => r.kind === v }],
      initialSort: { key: "name", dir: 1 },
      columns: [
        { key: "name", label: "Name", sort: (r) => (r.dir ? "0" : "1") + r.name.toLowerCase(), render: (r) => r.dir
          ? "<a class='link fx-dir' data-path='" + esc(r.path) + "'>" + svg("folder", "sm") + " " + esc(r.name) + "/</a>"
          : "<span class='mono small'>" + esc(r.name) + "</span>" },
        { key: "kind", label: "Type", render: (r) => "<span class='badge'>" + esc(r.kind) + "</span>" + (r.ext ? " <span class='muted small'>" + esc(r.ext) + "</span>" : "") },
        { key: "bytes", label: "Size", cls: "num", render: (r) => esc(size(r.bytes)) + (r.dir ? " <span class='muted small'>· " + num(r.files) + " files</span>" : "") },
        { key: "compressed_bytes", label: "Stored", cls: "num", render: (r) => r.dir ? "" : esc(size(r.compressed_bytes)) },
        { key: "modified", label: "Modified", render: (r) => r.dir ? "" : esc(r.modified ? r.modified.replace("T", " ") : "—") },
        { key: "crc32", label: "CRC-32", sortable: false, render: (r) => r.dir ? "" : "<code class='small'>" + esc(r.crc32) + "</code>" },
        { key: "mode", label: "Permissions", sortable: false, render: (r) => r.dir ? "" : esc(r.mode || "—") },
        { key: "dl", label: "", sortable: false, render: (r) => r.dir || !data.can_download ? "" :
          "<a class='btn ghost sm' download href='/api/projects/" + esc(p.slug) + "/storage/files/raw?path=" + encodeURIComponent(r.path) + "'>" + svg("download", "sm") + "</a>" },
      ],
    });
    function draw() {
      crumbs.innerHTML = "";
      const parts = cwd ? cwd.split("/") : [];
      const root = el("a", "link", esc(data.root || "project")); root.onclick = () => { cwd = ""; draw(); }; crumbs.append(root);
      parts.forEach((part, i) => { crumbs.append(el("span", "muted", "/")); const a = el("a", "link", esc(part)); a.onclick = () => { cwd = parts.slice(0, i + 1).join("/"); draw(); }; crumbs.append(a); });
      table.redraw(rowsFor());
    }
    // A search looks through every folder, not just the open one.
    const searchBox = table.querySelector(".dt-search");
    searchBox.placeholder = "Search all paths";
    searchBox.addEventListener("input", () => table.redraw(searchBox.value.trim() ? files.map((f) => ({ ...f, name: f.path })) : rowsFor()));
    table.addEventListener("click", (e) => { const a = e.target.closest(".fx-dir"); if (a) { cwd = a.dataset.path; searchBox.value = ""; draw(); } });
    const head = el("div", "row wrap");
    head.append(el("span", "muted small", "Deployment #" + data.deployment.number + " · " + num(files.length) + " files · " + num(dirs.size) + " folders"), el("span", "spacer"));
    if (verify) head.append(verify);
    listHost.append(table);
    wrap.append(head, crumbs, verifyOut, listHost);
    draw();
    wrap.go = (path) => { cwd = path; searchBox.value = ""; draw(); };      // for a directory tree next to it (modules.js)
    return wrap;
  }

  async function storageFiles(p, body) {
    const data = await Api.get("/api/projects/" + p.slug + "/storage/files");
    if (!data.available) return body.append(unavailable(data.reason));
    const c = panel("File explorer", "The deployed source as stored by Codeskys. Files open as downloads and are never run in the browser.");
    const pad = el("div", "card-pad"); pad.append(fileExplorer(p, data)); c.append(pad); body.append(c);
  }

  const VALID_TONE = { valid: "live", warning: "warn", invalid: "bad", not_checked: "" };
  async function storageDatasets(p, body) {
    const d = await Api.get("/api/projects/" + p.slug + "/storage/datasets");
    if (!d.available) return body.append(unavailable(d.reason));
    const rows = d.datasets;
    body.append(kpis([
      ["Datasets", num(rows.length), "data files in deployment #" + d.deployment.number],
      ["Total size", size(rows.reduce((a, r) => a + r.bytes, 0)), [...new Set(rows.map((r) => r.format))].slice(0, 4).join(", ") || "—"],
      ["Validation issues", num(rows.filter((r) => r.validation === "warning" || r.validation === "invalid").length), "files that do not parse cleanly", rows.some((r) => r.validation === "invalid") ? "bad" : ""],
      ["Integrity", rows.some((r) => r.integrity === "corrupt") ? "Damaged" : rows.length ? "Intact" : "—", num(rows.filter((r) => r.integrity === "ok").length) + " CRC-checked", rows.some((r) => r.integrity === "corrupt") ? "bad" : ""],
    ]));
    const c = panel("Dataset inventory", "Formats, structure and validation read from the files themselves. Versions compare the stored deployments.");
    c.append(dataTable({
      rows, empty: "This deployment contains no data files.", searchText: (r) => r.path + " " + r.format,
      filters: [{ key: "validation", label: "Validation", options: [["valid", "valid"], ["warning", "warning"], ["invalid", "invalid"], ["not_checked", "not checked"]], match: (r, v) => r.validation === v },
                { key: "format", label: "Format", options: [...new Set(rows.map((r) => r.format))].map((f) => [f, f]), match: (r, v) => r.format === v }],
      columns: [
        { key: "path", label: "Dataset", render: (r) => "<b>" + esc(r.name) + "</b><div class='muted small mono'>" + esc(r.path) + "</div>" },
        { key: "format", label: "Format" },
        { key: "bytes", label: "Size", cls: "num", render: (r) => esc(size(r.bytes)) },
        { key: "rows", label: "Rows", cls: "num", render: (r) => esc(num(r.rows)) },
        { key: "columns", label: "Columns", cls: "num", render: (r) => esc(num(r.columns)) },
        { key: "validation", label: "Validation", render: (r) => "<span class='badge " + VALID_TONE[r.validation] + "'>" + esc(r.validation.replace("_", " ")) + "</span>" },
        { key: "integrity", label: "Integrity", render: (r) => "<span class='badge " + (r.integrity === "ok" ? "live" : r.integrity === "corrupt" ? "bad" : "") + "'>" + esc(r.integrity.replace("_", " ")) + "</span>" },
        { key: "version", label: "Version", cls: "num", render: (r) => "v" + r.version },
        { key: "used_by", label: "Used by", sort: (r) => r.used_by.length, render: (r) => r.used_by.length ? num(r.used_by.length) + " file" + (r.used_by.length === 1 ? "" : "s") : "<span class='muted'>none found</span>" },
      ],
      expand: (r) => {
        const x = el("div", "dt-more");
        x.innerHTML = "<div class='kvgrid'>" +
          "<div><span>Validation</span><b>" + esc(r.detail || "—") + "</b></div>" +
          "<div><span>CRC-32</span><code>" + esc(r.crc32) + "</code></div>" +
          "<div><span>Modified</span><b>" + esc(r.modified ? r.modified.replace("T", " ") : "—") + "</b></div>" +
          "<div><span>First seen</span><b>" + (r.first_seen ? "deployment #" + r.first_seen : "—") + "</b></div></div>" +
          (r.header ? "<p class='small muted'>Columns / keys</p><div class='row wrap'>" + r.header.map((h) => "<code class='small'>" + esc(h) + "</code>").join(" ") + "</div>" : "") +
          (r.used_by.length ? "<p class='small muted'>Referenced by</p><div class='row wrap'>" + r.used_by.map((u) => "<code class='small'>" + esc(u) + "</code>").join(" ") + "</div>" : "") +
          (r.history.length ? "<p class='small muted'>Stored versions</p><table class='table'><thead><tr><th>Deployment</th><th>CRC-32</th><th>Size</th></tr></thead><tbody>" +
            r.history.map((h) => "<tr><td>#" + h.deployment + "</td><td><code>" + esc(h.crc32) + "</code></td><td>" + esc(size(h.bytes)) + "</td></tr>").join("") + "</tbody></table>" : "");
        return x;
      },
    }));
    body.append(c);
  }

  K.storagePages = { files: storageFiles, datasets: storageDatasets, explorer: fileExplorer };
  K.route("projects/:slug/storage", (a, params) => K.projectShell(a.slug, "storage", async (p, body) => {
    const tab = params.tab || "";
    body.append(tabs(p.slug, "storage", tab, STORAGE_TABS));
    if (tab === "files") return storageFiles(p, body);
    if (tab === "datasets") return storageDatasets(p, body);
    if (tab === "volumes") return body.append(await K.volumesCard(p));
    if (tab === "objects") return body.append(await K.storageCard(p));
    if (tab === "databases") return body.append(await K.databasesCard(p));
    return storageOverview(p, body);
  }));

  // ------------------------------------------------------------------ Reviews
  // Backed by kova/reviewengine.py: a review runs on the job queue (queued -> running -> completed / failed /
  // cancelled); every check is stored with its status and evidence, and the page shows exactly what was stored.
  const sevCounts = (c) => SEV.filter((s) => c[s]).map((s) => sevBadge(s).replace(">" + s + "<", ">" + c[s] + " " + s + "<")).join(" ") || "<span class='badge live'>no findings</span>";
  const CHECK_TONE = { PASSED: "live", FAILED: "bad", WARNING: "warn", SKIPPED: "", ERROR: "bad", RUNNING: "accent" };
  const RUN_TONE = { queued: "", running: "accent", completed: "live", failed: "bad", cancelled: "" };
  const OVERALL = { passed: ["live", "Passed"], warnings: ["warn", "Passed with warnings"], failed: ["bad", "Failed"], incomplete: ["warn", "Incomplete"] };
  const checkBadge = (s) => "<span class='badge " + CHECK_TONE[s] + "'>" + esc(s) + "</span>";
  const runBadge = (s) => "<span class='badge " + (RUN_TONE[s] || "") + "'>" + esc(s) + "</span>";
  const overallBadge = (o) => o && OVERALL[o] ? "<span class='badge " + OVERALL[o][0] + "'>" + OVERALL[o][1] + "</span>" : "";
  const isLive = (r) => r.status === "queued" || r.status === "running";
  const fileRef = (x) => x.file ? "<code class='small'>" + esc(x.file) + (x.line ? ":" + x.line : "") + "</code>" : "<span class='muted'>—</span>";
  const list = (items) => "<ul class='rv-evidence'>" + items.map((e) => "<li><code>" + esc(e) + "</code></li>").join("") + "</ul>";

  // Polls the status endpoint while a review is queued or running; calls onDone(review) when it ends.
  function progressCard(p, r, canRun, onDone) {
    const c = panel("Review #" + r.id + " in progress", "Checks run one after another on the Codeskys worker; this page updates by itself.");
    const pad = el("div", "card-pad stack");
    const line = el("div", "row wrap");
    const bar = el("div", "meter rv-meter"); const fill = el("div"); bar.append(fill);
    const now = el("div", "muted small");
    pad.append(line, bar, now); c.append(pad);
    if (canRun) {
      const stop = K.btn("Cancel review", { cls: "ghost sm", icon: "x", onClick: async () => {
        K.spin(stop, "Cancelling…");
        try { const x = await Api.post("/api/projects/" + p.slug + "/reviews/" + r.id + "/cancel"); toast(x.status === "cancelled" ? "Review cancelled" : "Stopping after the current check"); }
        catch (e) { toast(e.message, "error"); K.unspin(stop); }
      } });
      c.querySelector(".actions").append(stop);
    }
    function draw(x) {
      const done = x.progress.done || 0, total = x.progress.total || 0;
      line.innerHTML = runBadge(x.status) + " <span class='small'>" + (x.status === "queued"
        ? "Waiting for the worker" + (x.queue_position ? " · " + x.queue_position + " job" + (x.queue_position === 1 ? "" : "s") + " ahead" : "")
        : num(done) + " of " + num(total) + " checks finished") + "</span>" + (x.cancel_requested ? " <span class='badge warn'>stopping</span>" : "");
      fill.style.width = (total ? Math.round(done * 100 / total) : 0) + "%";
      now.textContent = x.status === "running" ? (x.progress.current ? "Running: " + x.progress.current : "Starting…") + (x.started_at ? " · started " + timeAgo(x.started_at) : "") : "Queued " + timeAgo(x.created_at);
    }
    draw(r);
    const hash = location.hash;
    (async function poll() {
      for (;;) {
        await new Promise((res) => setTimeout(res, 1500));
        if (location.hash !== hash || !document.body.contains(c)) return;    // the page was left or redrawn
        let x;
        try { x = (await Api.get("/api/projects/" + p.slug + "/reviews/" + r.id + "/status")).review; }
        catch (e) { now.textContent = "Could not read the progress: " + e.message + " (retrying)"; continue; }
        if (!isLive(x)) return onDone(x);
        draw(x);
      }
    })();
    return c;
  }

  function factsCard(r) {
    const f = r.facts || {};
    const g = el("div", "card-pad kvgrid");
    const add = (k, v) => g.append(el("div", "", "<span>" + esc(k) + "</span><b class='" + (v === "UNKNOWN" ? "muted" : "") + "'>" + esc(v == null || v === "" ? "—" : Array.isArray(v) ? (v.length ? v.join(", ") : "none") : v) + "</b>"));
    if (r.engine >= 2) {
      add("Project type", f.project_type); add("Framework", f.framework); add("Language", f.language);
      add("Runtime", f.runtime); add("Runtime version", f.runtime_version); add("Application root", f.root_dir);
      add("Entry point", f.entry_point); add("Package manager", f.package_manager); add("Install command", f.install);
      add("Build command", f.build); add("Start command", f.start); add("Output directory", f.output); add("Port", f.port);
      add("Dependency files", f.dependency_files); add("Lock files", f.lock_files); add("Dockerfile", f.dockerfile);
      add("Docker Compose", f.compose); add("Configuration files", f.config_files);
      add("Files", f.files != null ? num(f.files) + (f.unpacked ? " (" + f.unpacked + ")" : "") : null);
      add("Services", f.services); add("Source", f.source ? f.source + (f.source_complete === false ? " (partial)" : "") : "not available");
    } else {
      add("Project type", f.label); add("Framework", f.framework); add("Application root", f.root_dir ? f.root_dir + "/" : f.label ? "top of the upload" : "");
      add("Start command", f.settings && f.settings.start); add("Install", f.settings && f.settings.install); add("Runtime", f.settings && f.settings.runtime);
      add("Files", f.files != null ? num(f.files) + " (" + (f.unpacked || "") + ")" : ""); add("Services", f.services && f.services.length ? f.services.join(", ") : "none detected");
    }
    return g;
  }

  function reviewDetail(p, r, body, canRun) {
    if (r.status === "failed" || r.status === "cancelled") {
      body.append(el("div", "callout " + (r.status === "failed" ? "bad" : "warn"), svg("alert") + "<div><b>Review " + esc(r.status) + ".</b> " + esc(r.error || "") +
        " Results below are the checks that finished before it stopped; it is not reported as passed.</div>"));
    }
    body.append(kpis(SEV.map((s) => [s, String(r.counts[s] || 0), s === "info" ? "observations" : "findings", r.counts[s] && SEV_TONE[s]])));
    const cs = r.checks_summary;
    if (cs) body.append(kpis([
      ["Total checks", num(cs.total), "executed or explained"], ["Passed", num(cs.passed), "checks", cs.passed ? "" : ""],
      ["Failed", num(cs.failed), "checks", cs.failed ? "bad" : ""], ["Warnings", num(cs.warning), "checks", cs.warning ? "warn" : ""],
      ["Skipped", num(cs.skipped), "not applicable or not possible"], ["Errors", num(cs.error), "could not execute", cs.error ? "bad" : ""],
      ["Duration", duration(r.duration_ms), r.started_at ? "started " + dateTime(r.started_at) : ""],
    ]));
    const meta = panel("Review #" + r.id, (r.started_at ? "Started " + dateTime(r.started_at) : "Run " + dateTime(r.created_at)) +
      (r.completed_at ? " · completed " + dateTime(r.completed_at) : "") + " · " + duration(r.duration_ms) +
      (r.source_deployment ? " · source of deployment #" + r.source_deployment.number : r.source ? " · " + r.source.origin : "") +
      (r.rerun_of ? " · re-run of #" + r.rerun_of : ""));
    meta.querySelector(".card-head h3").insertAdjacentHTML("beforeend", " " + runBadge(r.status) + " " + overallBadge(r.overall));
    if (canRun && !isLive(r)) {
      const again = K.btn("Re-run", { cls: "ghost sm", icon: "refresh", onClick: async () => {
        K.spin(again, "Starting…");
        try { const x = await Api.post("/api/projects/" + p.slug + "/reviews/" + r.id + "/rerun"); toast("Review #" + x.review.id + " queued"); K.go("#/projects/" + p.slug + "/reviews?id=" + x.review.id); }
        catch (e) { toast(e.message, "error"); K.unspin(again); }
      } });
      meta.querySelector(".actions").append(again);
    }
    meta.append(factsCard(r));
    if (r.engine < 2) meta.append(el("div", "card-pad muted small", "This review was made before the review engine: only its findings and passed checks were stored."));
    body.append(meta);
    if (r.comparison) {
      const cmp = r.comparison;
      const c = panel("Compared with review #" + cmp.against, dateTime(cmp.against_at));
      const pad = el("div", "card-pad row wrap");
      pad.append(el("span", "badge " + (cmp.new.length ? "warn" : ""), cmp.new.length + " new"), el("span", "badge live", cmp.resolved.length + " resolved"), el("span", "badge", cmp.unchanged + " unchanged"));
      c.append(pad);
      if (cmp.resolved.length) { const ul = el("ul", "card-pad small rv-resolved"); cmp.resolved.forEach((x) => ul.append(el("li", "", sevBadge(x.severity) + " " + esc(x.title)))); c.append(ul); }
      body.append(c);
    }
    const isNew = new Set(r.comparison ? r.comparison.new : []);
    const c = panel("Findings", "Each finding comes from a check that failed or warned, with the evidence it is based on. Secret values are never shown.");
    c.append(dataTable({
      rows: r.findings, empty: r.findings.length ? "No findings match." : "No findings: no executed check failed or warned.", pageSize: 50,
      searchText: (x) => [x.title, x.description, x.file || "", x.rule_id || "", ...(x.evidence || [])].join(" "),
      filters: [{ key: "severity", label: "Severity", options: SEV.map((s) => [s, s]), match: (x, v) => x.severity === v },
                { key: "category", label: "Category", options: [...new Map(r.findings.map((x) => [x.category, x.category_label || x.category]))].map(([k, l]) => [k, l]), match: (x, v) => x.category === v }],
      columns: [
        { key: "severity", label: "Severity", sort: (x) => SEV.indexOf(x.severity), render: (x) => sevBadge(x.severity) },
        { key: "title", label: "Finding", cls: "rv-wide", render: (x) => "<b>" + esc(x.title) + "</b>" + (isNew.has(x.fingerprint) ? " <span class='badge accent'>new</span>" : "") + "<div class='muted small'>" + esc((x.description || "").slice(0, 160)) + ((x.description || "").length > 160 ? "…" : "") + "</div>" },
        { key: "category", label: "Category", render: (x) => esc(x.category_label || x.category) },
        { key: "file", label: "File", sort: (x) => x.file || "~", render: fileRef },
        { key: "evidence", label: "Evidence", sort: (x) => x.evidence.length, render: (x) => num(x.evidence.length) },
        { key: "rule_id", label: "Rule", cls: "rv-rule", render: (x) => "<code class='small' title='" + esc(x.rule_id || x.code || "") + "'>" + esc(x.rule_id || x.code || "") + "</code>" },
      ],
      expand: (x) => {
        const d = el("div", "dt-more");
        d.innerHTML = "<p>" + esc(x.description) + "</p>" +
          "<div class='kvgrid'><div><span>Check</span><b>" + esc(x.check_id ? x.check_id + " · " + x.check_name : "—") + "</b></div>" +
          "<div><span>Rule</span><code>" + esc(x.rule_id || x.code || "—") + "</code></div>" +
          "<div><span>Affected file</span>" + fileRef(x) + "</div></div>" +
          (x.impact ? "<p class='small muted'>Impact</p><p>" + esc(x.impact) + "</p>" : "") +
          (x.evidence.length ? "<p class='small muted'>Technical evidence</p>" + list(x.evidence) : "") +
          (x.recommendation ? "<p class='small muted'>Recommended fix</p><p>" + esc(x.recommendation) + "</p>" : "") +
          (x.doc_url && /^https:\/\//.test(x.doc_url) ? "<p><a class='link' target='_blank' rel='noopener noreferrer' href='" + esc(x.doc_url) + "'>Documentation " + svg("external", "sm") + "</a></p>" : "");
        return d;
      },
    }));
    body.append(c);
    if (r.checks && r.checks.length) {
      const cats = el("div", "card-pad row wrap rv-cats");
      r.categories.forEach((k) => cats.append(el("span", "badge " + (k.failed || k.error ? "bad" : k.warning ? "warn" : k.passed ? "live" : ""),
        esc(k.label) + " · " + k.passed + "/" + k.total + " passed" + (k.failed ? " · " + k.failed + " failed" : "") + (k.warning ? " · " + k.warning + " warn" : "") + (k.error ? " · " + k.error + " error" : ""))));
      const ck = panel("Checks", "Every check of this review with its actual result. Skipped checks were not counted as passed.");
      ck.append(cats, dataTable({
        rows: r.checks, pageSize: 60, searchText: (x) => [x.check_id, x.name, x.result, ...(x.evidence || [])].join(" "),
        filters: [{ key: "status", label: "Status", options: ["PASSED", "FAILED", "WARNING", "SKIPPED", "ERROR"].map((s) => [s, s]), match: (x, v) => x.status === v },
                  { key: "category", label: "Category", options: r.categories.map((k) => [k.key, k.label]), match: (x, v) => x.category === v }],
        columns: [
          { key: "status", label: "Status", sort: (x) => ["FAILED", "ERROR", "WARNING", "SKIPPED", "PASSED", "RUNNING"].indexOf(x.status), render: (x) => checkBadge(x.status) },
          { key: "name", label: "Check", cls: "rv-wide", render: (x) => "<b>" + esc(x.name) + "</b>" + (x.mandatory ? " <span class='badge'>mandatory</span>" : "") + "<div class='muted small'><code>" + esc(x.check_id) + "</code> · " + esc(x.category_label) + "</div>" },
          { key: "result", label: "Result", cls: "wrap", render: (x) => esc(x.result) },
          { key: "duration_ms", label: "Took", cls: "num", render: (x) => x.duration_ms == null ? "—" : esc(duration(x.duration_ms)) },
        ],
        expand: (x) => {
          const d = el("div", "dt-more");
          d.innerHTML = "<p>" + esc(x.description) + "</p><div class='kvgrid'><div><span>Rule</span><code>" + esc(x.rule_id) + "</code></div>" +
            "<div><span>Severity if it fails</span>" + sevBadge(x.severity) + "</div><div><span>Finished</span><b>" + esc(x.finished_at ? dateTime(x.finished_at) : "—") + "</b></div></div>" +
            (x.status === "SKIPPED" ? "<p class='small muted'>Why it was skipped</p><p>" + esc(x.applicable ? "The check applies to this project but could not be carried out here, so it is not verified. " : "The check does not apply to this project. ") + esc(x.result) + "</p>" : "") +
            (x.evidence.length ? "<p class='small muted'>Evidence</p>" + list(x.evidence) : "") +
            (x.status !== "PASSED" && x.recommendation ? "<p class='small muted'>Recommended solution</p><p>" + esc(x.recommendation) + "</p>" : "");
          return d;
        },
      }));
      body.append(ck);
      const notChecked = r.checks.filter((x) => (x.status === "SKIPPED" && x.applicable) || x.status === "ERROR");
      if (notChecked.length) {
        const nc = panel("Not verified", notChecked.length + " applicable check" + (notChecked.length === 1 ? "" : "s") + " could not be carried out. They are not counted as passed.");
        const ul = el("ul", "card-pad small rv-evidence"); notChecked.forEach((x) => ul.append(el("li", "", checkBadge(x.status) + " <b>" + esc(x.name) + "</b> — " + esc(x.result)))); nc.append(ul);
        body.append(nc);
      }
    }
    if (r.passed && r.passed.length) {
      const ok = panel("Passed checks", r.passed.length + " checks ran and found no problem.");
      const ul = el("ul", "card-pad small rv-passed"); r.passed.forEach((x) => ul.append(el("li", "", svg("check", "sm") + " " + esc(x)))); ok.append(ul);
      body.append(ok);
    }
  }

  async function settingsCard(p) {
    const d = await Api.get("/api/projects/" + p.slug + "/review-settings");
    const s = d.settings;
    const c = panel("Review settings", "Health endpoint, essential pages and network limits used by the next review.");
    const det = el("details", "card-pad rv-settings"); det.append(el("summary", "small", "Health endpoint: " + esc(s.health_path || "not configured") + " · essential pages: " + s.essential_paths.length + " · timeout " + s.timeout_s + " s · retries " + s.retries));
    const form = el("div", "stack");
    const field = (label, input) => { const f = el("div", "field"); f.append(el("label", "", esc(label)), input); form.append(f); return input; };
    const hp = el("input", "input"); hp.placeholder = "/health"; hp.value = s.health_path; field("Health endpoint path (optional)", hp);
    const req = el("input"); req.type = "checkbox"; req.checked = s.health_required;
    const reqL = el("label", "row small"); reqL.append(req, el("span", "", "A failing health endpoint fails the review (otherwise it is a warning)")); form.append(reqL);
    const ep = el("textarea", "input"); ep.rows = 3; ep.placeholder = "/\n/about"; ep.value = s.essential_paths.join("\n"); field("Essential pages, one path per line (optional)", ep);
    const to = el("input", "input"); to.type = "number"; to.min = 3; to.max = 30; to.value = s.timeout_s; field("Timeout per request (seconds)", to);
    const rt = el("input", "input"); rt.type = "number"; rt.min = 0; rt.max = 3; rt.value = s.retries; field("Retries for the home page", rt);
    if (d.can_edit) {
      const save = K.btn("Save settings", { cls: "sm", onClick: async () => {
        K.spin(save, "Saving…");
        try { await Api.put("/api/projects/" + p.slug + "/review-settings", { health_path: hp.value, health_required: req.checked, essential_paths: ep.value, timeout_s: +to.value, retries: +rt.value }); toast("Review settings saved"); }
        catch (e) { toast(e.message, "error"); }
        K.unspin(save);
      } });
      form.append(save);
    } else form.querySelectorAll("input,textarea").forEach((i) => (i.disabled = true));
    det.append(form); c.append(det);
    return c;
  }

  K.route("projects/:slug/reviews", (a, params) => K.projectShell(a.slug, "reviews", async (p, body) => {
    const data = await Api.get("/api/projects/" + p.slug + "/reviews");
    const reviews = data.reviews;
    const top = el("div", "row wrap");
    top.append(el("span", "muted small", reviews.length ? reviews.length + " review" + (reviews.length === 1 ? "" : "s") + " recorded" : "No review has been run yet."), el("span", "spacer"));
    if (data.can_run) {
      const run = K.btn("Run review", { cls: "accent", icon: "refresh", onClick: async () => {
        K.spin(run, "Starting…");
        try { const r = await Api.post("/api/projects/" + p.slug + "/reviews"); toast("Review #" + r.review.id + " queued"); K.go("#/projects/" + p.slug + "/reviews?id=" + r.review.id); }
        catch (e) { toast(e.message, "error"); K.unspin(run); if (e.data && e.data.review_id) K.go("#/projects/" + p.slug + "/reviews?id=" + e.data.review_id); }
      } });
      if (data.active) { run.disabled = true; run.title = "Review #" + data.active + " is still running"; }
      top.append(run);
    }
    body.append(top);
    const pick = params.id ? +params.id : (reviews[0] && reviews[0].id);
    const host = el("div", "stack"); body.append(host);
    const show = async (id) => {
      host.innerHTML = "";
      host.append(el("div", "muted small", "Loading review #" + id + "…"));
      try {
        const r = (await Api.get("/api/projects/" + p.slug + "/reviews/" + id)).review;
        host.innerHTML = "";
        if (isLive(r)) {
          const st = (await Api.get("/api/projects/" + p.slug + "/reviews/" + id + "/status")).review;
          host.append(progressCard(p, st, data.can_run, (done) => { toast("Review #" + done.id + " " + done.status); K.render(); }));
        } else reviewDetail(p, r, host, data.can_run);
      } catch (e) { host.innerHTML = ""; host.append(unavailable(e.message)); }
    };
    if (pick) await show(pick);
    else body.append(unavailable("Run a review to inspect this project's source, configuration, deployment, security, dependencies, health and performance. Every result comes from a check that actually ran; checks that cannot run here are listed as skipped."));
    if (data.can_run || reviews.length) body.append(await settingsCard(p).catch((e) => unavailable(e.message)));
    if (reviews.length) {
      const c = panel("Review history", "Every review is kept; open one to see its original results.");
      c.append(dataTable({
        rows: reviews, pageSize: 10,
        columns: [
          { key: "id", label: "Review", render: (r) => "<a class='link' href='#/projects/" + esc(p.slug) + "/reviews?id=" + r.id + "'>#" + r.id + "</a>" + (r.id === pick ? " <span class='badge accent'>shown</span>" : "") },
          { key: "status", label: "Status", render: (r) => runBadge(r.status) + " " + overallBadge(r.overall) },
          { key: "created_at", label: "Run", render: (r) => esc(dateTime(r.started_at || r.created_at)) + " <span class='muted small'>" + esc(timeAgo(r.created_at)) + "</span>" },
          { key: "checks_summary", label: "Checks", sortable: false, render: (r) => isLive(r) ? esc(r.progress.done + "/" + r.progress.total + " run") : r.checks_summary ? num(r.checks_summary.passed) + "/" + num(r.checks_summary.total) + " passed" + (r.checks_summary.failed ? " · <span class='badge bad'>" + r.checks_summary.failed + " failed</span>" : "") + (r.checks_summary.skipped ? " <span class='muted small'>· " + r.checks_summary.skipped + " skipped</span>" : "") + (r.checks_summary.error ? " · <span class='badge bad'>" + r.checks_summary.error + " error</span>" : "") : "<span class='muted'>findings only</span>" },
          { key: "counts", label: "Findings", sortable: false, render: (r) => isLive(r) ? "—" : sevCounts(r.counts) },
          { key: "source_deployment", label: "Source", sort: (r) => r.source_deployment ? r.source_deployment.number : 0, render: (r) => r.source_deployment ? "deployment #" + r.source_deployment.number : "<span class='muted'>—</span>" },
          { key: "duration_ms", label: "Took", cls: "num", render: (r) => esc(duration(r.duration_ms)) },
        ],
      }));
      body.append(c);
    }
  }));
})();
