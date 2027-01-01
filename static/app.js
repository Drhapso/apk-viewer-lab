(() => {
  "use strict";

  const state = {
    apkId: null,
    data: null,
    manifestMode: "xml",
    permRisk: "all",
    compType: "all",
    env: null,
    selectedFile: null,
    jobPollTimer: null,
  };

  const CAT_COLORS = {
    DEX: "#38bdf8",
    Nativo: "#a855f7",
    Recursos: "#22c55e",
    Assets: "#f59e0b",
    "META-INF": "#64748b",
    Manifiesto: "#f43f5e",
    Metadatos: "#06b6d4",
    Otros: "#94a3b8",
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[m]));
  }

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleString("es-CO"); } catch { return iso; }
  }

  function showToast(msg, kind = "") {
    const t = $("toast");
    t.textContent = msg;
    t.className = `toast ${kind}`;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add("hidden"), 4000);
  }

  function setLoading(active, text = "Analizando APK con Android Build-Tools…") {
    $("loadingText").textContent = text;
    $("loadingOverlay").classList.toggle("hidden", !active);
  }

  async function apiGet(url) {
    const res = await fetch(url);
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `Error ${res.status}`);
    return json;
  }

  async function loadLocalApks() {
    try {
      const { apks } = await apiGet("/api/apks");
      const wrap = $("localApkList");
      if (!apks.length) {
        wrap.innerHTML = `<p class="muted">No se encontraron archivos <code>.apk</code> aún en tu carpeta de proyectos.</p>`;
        return;
      }
      wrap.innerHTML = apks.map((a) => `
        <button class="local-apk-card" data-path="${esc(a.path)}">
          <strong>${esc(a.name)}</strong>
          <div class="apk-path">${esc(a.path)}</div>
          <div class="apk-foot">
            <span>${fmtBytes(a.size_bytes)}</span>
            <span>${fmtDate(a.modified)}</span>
          </div>
        </button>
      `).join("");
      wrap.querySelectorAll(".local-apk-card").forEach((btn) => {
        btn.addEventListener("click", () => analyzeByPath(btn.dataset.path));
      });
    } catch (e) {
      $("localApkList").innerHTML = `<p class="muted">Error buscando APKs: ${esc(e.message)}</p>`;
    }
  }

  async function analyzeByPath(path) {
    if (!path || !path.trim()) return;
    setLoading(true, `Analizando ${path.split(/[\\/]/).pop()}…`);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: path.trim() }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "No se pudo analizar el APK");
      state.apkId = json.id;
      state.data = json.analysis;
      renderAll();
      showToast(`APK analizado: ${state.data.app.label}`, "ok");
    } catch (e) {
      showToast(e.message, "error");
    } finally {
      setLoading(false);
    }
  }

  async function uploadAndAnalyze(file) {
    if (!file) return;
    setLoading(true, `Subiendo y analizando ${file.name}…`);
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch("/api/upload", { method: "POST", body: fd });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "Error subiendo el archivo");
      state.apkId = json.id;
      state.data = json.analysis;
      renderAll();
      showToast(`APK analizado: ${state.data.app.label}`, "ok");
    } catch (e) {
      showToast(e.message, "error");
    } finally {
      setLoading(false);
    }
  }

  async function loadEnvStatus() {
    try {
      state.env = await apiGet("/api/status");
      renderEmulatorTab();
    } catch (e) {
      showToast(`No se pudo consultar entorno Android: ${e.message}`, "error");
    }
  }

  function renderAll() {
    const d = state.data;
    if (!d) return;

    $("loaderView").classList.add("hidden");
    $("inspectorView").classList.remove("hidden");
    $("btnExportMd").disabled = false;
    $("btnExportJson").disabled = false;
    $("btnQuickEmu").disabled = false;
    $("btnSwitchApk").style.display = "inline-flex";

    // Hero
    const iconUrl = `/api/icon?id=${encodeURIComponent(state.apkId)}`;
    $("heroIcon").src = iconUrl;
    $("phoneIcon").src = iconUrl;
    $("heroLabel").textContent = d.app.label;
    $("heroPackage").textContent = d.app.package_name || "(sin paquete)";
    $("heroFileMeta").textContent = `${d.file.name} · ${fmtBytes(d.file.size_bytes)} · SHA-256: ${d.file.sha256.slice(0, 16)}…`;

    const badges = [];
    if (d.manifest.flags.debuggable) badges.push(`<span class="badge badge-warn">DEBUGGABLE</span>`);
    else badges.push(`<span class="badge badge-ok">RELEASE</span>`);
    if (d.signature.verified) badges.push(`<span class="badge badge-ok">Firmado</span>`);
    else badges.push(`<span class="badge badge-crit">Firma inválida</span>`);
    if (d.signature.is_debug_key) badges.push(`<span class="badge badge-warn">Llave Debug</span>`);
    if (d.manifest.flags.test_only) badges.push(`<span class="badge badge-info">testOnly</span>`);
    $("heroBuildBadges").innerHTML = badges.join("");

    $("statVersion").textContent = `${d.app.version_name || "—"} (${d.app.version_code || "—"})`;
    $("statMinSdk").textContent = `API ${d.app.min_sdk || "—"}`;
    $("statTargetSdk").textContent = `API ${d.app.target_sdk || "—"}`;
    $("statSize").textContent = fmtBytes(d.file.size_bytes);

    // Tab counts
    $("cntPerms").textContent = d.permissions.length;
    const totalComps = Object.values(d.components).reduce((acc, arr) => acc + arr.length, 0);
    $("cntComps").textContent = totalComps;
    $("cntFiles").textContent = d.files_count;

    renderOverview();
    renderManifest();
    renderPermissions();
    renderComponents();
    renderSignature();
    renderDexAndNative();
    renderFiles();
    renderResources();
    loadEnvStatus();
  }

  function renderOverview() {
    const d = state.data;
    const flags = d.manifest.flags;

    // Phone mockup
    $("phoneLabel").textContent = d.app.label;
    $("phoneSdkTag").textContent = `API ${d.app.min_sdk || "?"} → ${d.app.target_sdk || "?"}`;
    $("phoneInfoList").innerHTML = [
      ["Paquete", d.app.package_name || "—"],
      ["Versión", `${d.app.version_name} (#${d.app.version_code})`],
      ["Mínimo", d.app.min_sdk_label],
      ["Permisos", `${d.permissions.length} (${d.permissions.filter((p) => p.risk === "high" || p.risk === "special").length} sensibles)`],
      ["ABIs", d.app.native_code.join(", ") || "Universal"],
      ["Idiomas", d.app.locales.length],
    ].map(([k, v]) => `<div class="phone-info-item"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");

    // Audit
    const critCount = d.audit.filter((a) => a.severity === "critical").length;
    const warnCount = d.audit.filter((a) => a.severity === "warning").length;
    const okCount = d.audit.filter((a) => a.severity === "ok").length;
    $("auditSummary").textContent = `${critCount} críticos · ${warnCount} alertas · ${okCount} correctos`;
    $("auditList").innerHTML = d.audit.map((a) => `
      <div class="audit-item ${esc(a.severity)}">
        <strong>${esc(a.title)}</strong>
        <p>${esc(a.detail)}</p>
      </div>
    `).join("");

    // Size breakdown
    $("sizeStackedBar").innerHTML = d.size_breakdown.map((s) => `
      <div class="stacked-seg" title="${esc(s.category)}: ${fmtBytes(s.compressed)} (${s.pct}%)"
           style="width:${Math.max(s.pct, 0.5)}%; background:${CAT_COLORS[s.category] || "#64748b"};"></div>
    `).join("");
    $("sizeLegend").innerHTML = d.size_breakdown.map((s) => `
      <div class="legend-item">
        <span class="legend-dot" style="background:${CAT_COLORS[s.category] || "#64748b"}"></span>
        <span>${esc(s.category)} (${s.files})</span>
        <span class="l-meta">${fmtBytes(s.compressed)} · ${s.pct}%</span>
      </div>
    `).join("");

    // Properties
    const props = [
      ["Actividad inicial", d.app.launchable_activity || "—"],
      ["Clase Application", flags.app_name_class || "(predeterminada)"],
      ["Compile SDK", `${d.app.compile_sdk || "—"} (${d.app.compile_sdk_label})`],
      ["allowBackup", flags.allow_backup === null ? "Por defecto" : String(flags.allow_backup)],
      ["usesCleartextTraffic", flags.uses_cleartext_traffic === null ? "Por defecto (false en API 28+)" : String(flags.uses_cleartext_traffic)],
      ["extractNativeLibs", flags.extract_native_libs === null ? "Por defecto" : String(flags.extract_native_libs)],
      ["supportsRtl", flags.supports_rtl === null ? "Por defecto" : String(flags.supports_rtl)],
      ["Network Security Config", flags.network_security_config || "Ninguna"],
      ["Tamaño descomprimido", fmtBytes(d.total_uncompressed)],
      ["MD5", d.file.md5],
      ["SHA-1", d.file.sha1],
      ["SHA-256", d.file.sha256],
    ];
    $("propertiesGrid").innerHTML = props.map(([k, v]) => `
      <div class="kv-item"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>
    `).join("");
  }

  function renderManifest() {
    const d = state.data;
    const text = state.manifestMode === "xml" ? d.manifest.xml : d.manifest.raw_tree;
    const q = $("manifestSearch").value.trim();
    if (!q) {
      $("manifestViewer").textContent = text || "(Manifiesto no disponible)";
      return;
    }
    const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
    $("manifestViewer").innerHTML = esc(text).replace(re, (m) => `<mark>${m}</mark>`);
  }

  function renderPermissions() {
    const d = state.data;
    const q = $("permSearch").value.trim().toLowerCase();
    const list = d.permissions.filter((p) => {
      if (state.permRisk !== "all" && p.risk !== state.permRisk) return false;
      if (q && !p.name.toLowerCase().includes(q) && !p.description.toLowerCase().includes(q) && !p.category.toLowerCase().includes(q)) return false;
      return true;
    });
    const riskBadge = {
      special: ["badge-crit", "Especial"],
      high: ["badge-warn", "Sensible / Runtime"],
      custom: ["badge-info", "Personalizado"],
      normal: ["badge-neutral", "Normal"],
    };
    $("permsList").innerHTML = list.length ? list.map((p) => {
      const [cls, lbl] = riskBadge[p.risk] || ["badge-neutral", p.risk];
      return `
        <div class="perm-card">
          <div class="perm-top">
            <span class="perm-name">${esc(p.name)}</span>
            <span class="badges-row">
              <span class="badge badge-neutral">${esc(p.category)}</span>
              <span class="badge ${cls}">${lbl}</span>
            </span>
          </div>
          <div class="perm-desc">${esc(p.description)}</div>
        </div>
      `;
    }).join("") : `<p class="muted">Ningún permiso coincide con el filtro actual.</p>`;

    // Features
    const fRows = [
      ...d.features.required.map((f) => `<div class="simple-row"><code>${esc(f)}</code><span class="badge badge-warn">Requerido</span></div>`),
      ...d.features.optional.map((f) => `<div class="simple-row"><code>${esc(f)}</code><span class="badge badge-ok">Opcional</span></div>`),
    ];
    $("featuresList").innerHTML = fRows.join("") || `<p class="muted">Sin declaraciones explícitas de uses-feature.</p>`;

    // Queries & libraries
    const qRows = [
      ...d.manifest.queries.packages.map((p) => `<div class="simple-row"><span>Package query: <code>${esc(p)}</code></span></div>`),
      ...d.manifest.queries.intents.map((i) => `<div class="simple-row"><span>Intent query: <code>${esc(i)}</code></span></div>`),
      ...d.manifest.uses_libraries.map((l) => `<div class="simple-row"><span>Library: <code>${esc(l.name)}</code></span><span class="badge badge-neutral">req: ${esc(l.required)}</span></div>`),
      ...d.manifest.custom_permissions.map((c) => `<div class="simple-row"><span>Perm. propio: <code>${esc(c.name)}</code></span><span class="badge badge-info">${esc(c.protection_level)}</span></div>`),
    ];
    $("queriesList").innerHTML = qRows.join("") || `<p class="muted">Sin queries, librerías externas ni permisos propios.</p>`;
  }

  function renderComponents() {
    const d = state.data;
    const q = $("compSearch").value.trim().toLowerCase();
    const all = [
      ...d.components.activities.map((c) => ({ ...c, group: "activities" })),
      ...d.components.services.map((c) => ({ ...c, group: "services" })),
      ...d.components.receivers.map((c) => ({ ...c, group: "receivers" })),
      ...d.components.providers.map((c) => ({ ...c, group: "providers" })),
    ];
    const filtered = all.filter((c) => {
      if (state.compType === "exported" && !c.exported_bool) return false;
      if (state.compType !== "all" && state.compType !== "exported" && c.group !== state.compType) return false;
      if (q) {
        const hay = JSON.stringify(c).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("compsList").innerHTML = filtered.length ? filtered.map((c) => `
      <div class="comp-card">
        <div class="comp-top">
          <span class="comp-name">${esc(c.name)}</span>
          <span class="badges-row">
            <span class="badge badge-neutral">${esc(c.type)}</span>
            ${c.is_launcher ? `<span class="badge badge-ok">LAUNCHER</span>` : ""}
            ${c.exported_bool
              ? `<span class="badge ${c.permission || c.is_launcher ? "badge-info" : "badge-warn"}">exportado</span>`
              : `<span class="badge badge-neutral">privado</span>`}
            ${c.permission ? `<span class="badge badge-ok" title="${esc(c.permission)}">permiso</span>` : ""}
            ${c.foreground_service_type ? `<span class="badge badge-info">fg: ${esc(c.foreground_service_type)}</span>` : ""}
          </span>
        </div>
        ${c.authorities ? `<div class="perm-desc">Authorities: <code>${esc(c.authorities)}</code></div>` : ""}
        ${c.permission ? `<div class="perm-desc">Protegido por: <code>${esc(c.permission)}</code></div>` : ""}
        ${c.intent_filters.map((f) => `
          <div class="intent-block">
            ${f.actions.length ? `<div>actions: ${f.actions.map(esc).join(", ")}</div>` : ""}
            ${f.categories.length ? `<div>categories: ${f.categories.map(esc).join(", ")}</div>` : ""}
            ${f.data.length ? `<div>data: ${f.data.map((dd) => esc(JSON.stringify(dd))).join(" ")}</div>` : ""}
          </div>
        `).join("")}
      </div>
    `).join("") : `<p class="muted">No hay componentes que coincidan con el filtro.</p>`;
  }

  function renderSignature() {
    const s = state.data.signature;
    const statusBadge = s.verified
      ? `<span class="badge badge-ok">Firma verificada por apksigner</span>`
      : `<span class="badge badge-crit">Firma NO verificada</span>`;
    const debugBadge = s.is_debug_key
      ? `<span class="badge badge-warn">Certificado de depuración (Android Debug)</span>`
      : `<span class="badge badge-ok">Certificado de producción / personalizado</span>`;
    $("sigSchemes").innerHTML = `
      <div class="badges-row" style="margin-bottom:10px;">${statusBadge} ${debugBadge}</div>
      <div class="scheme-grid">
        ${Object.entries(s.schemes).map(([k, v]) => `
          <div class="scheme-box ${v ? "active" : ""}">
            <div style="font-size:11px;color:var(--muted);text-transform:uppercase;">${esc(k)}</div>
            <strong style="color:${v ? "var(--ok)" : "var(--muted)"};">${v ? "Activo" : "No"}</strong>
          </div>
        `).join("")}
      </div>
      ${s.cert_v1_validity ? `
        <div class="kv-grid" style="margin-top:12px;">
          <div class="kv-item"><span>Válido desde (v1)</span><strong>${esc(fmtDate(s.cert_v1_validity.not_before))}</strong></div>
          <div class="kv-item"><span>Válido hasta (v1)</span><strong>${esc(fmtDate(s.cert_v1_validity.not_after))}</strong></div>
        </div>
      ` : ""}
    `;
    $("sigSigners").innerHTML = s.signers.length ? s.signers.map((sg) => `
      <div class="kv-grid" style="margin-bottom:10px;">
        ${Object.entries(sg).filter(([k]) => k !== "id").map(([k, v]) => `
          <div class="kv-item"><span>Firmante #${sg.id} · ${esc(k)}</span><strong>${esc(v)}</strong></div>
        `).join("")}
      </div>
    `).join("") : `<p class="muted">No se obtuvieron detalles de firmantes.</p>`;
    $("sigRaw").textContent = s.raw_output || "(Sin salida)";
  }

  function renderDexAndNative() {
    const d = state.data;
    $("dexFilesList").innerHTML = d.dex.files.length ? d.dex.files.map((x) => `
      <div class="dex-card">
        <div class="perm-top">
          <strong>${esc(x.name)}</strong>
          <span class="badge badge-info">DEX v${esc(x.version || "?")} · ${fmtBytes(x.size)}</span>
        </div>
        ${x.valid ? `
          <div class="perm-desc">
            Clases: <strong>${x.classes_count.toLocaleString()}</strong> ·
            Métodos: <strong>${x.methods.toLocaleString()}</strong> (${x.method_limit_pct}% del límite 65K) ·
            Strings: <strong>${x.strings.toLocaleString()}</strong> ·
            Campos: <strong>${x.fields.toLocaleString()}</strong>
          </div>
          <div class="progress"><div style="width:${Math.min(x.method_limit_pct, 100)}%"></div></div>
        ` : `<div class="perm-desc">Archivo DEX no estándar o inválido.</div>`}
      </div>
    `).join("") : `<p class="muted">Sin archivos DEX.</p>`;

    $("nativeLibsList").innerHTML = d.native.libs.length ? d.native.libs.map((l) => `
      <div class="simple-row" style="margin-bottom:6px;">
        <div>
          <code>${esc(l.abi)}/${esc(l.name)}</code>
          <span class="muted" style="font-size:11px;margin-left:6px;">${fmtBytes(l.size)}</span>
        </div>
        <span class="badges-row">
          ${l.bits ? `<span class="badge badge-neutral">${l.bits}-bit</span>` : ""}
          ${l.aligned_16kb === true ? `<span class="badge badge-ok">16 KB OK</span>` :
            l.aligned_16kb === false ? `<span class="badge badge-warn">4 KB (${l.min_load_align || "?"})</span>` : ""}
        </span>
      </div>
    `).join("") : `<p class="muted">Sin librerías nativas (app 100% Kotlin/Java).</p>`;

    const maxCls = d.dex.top_packages[0]?.classes || 1;
    $("topPackagesList").innerHTML = d.dex.top_packages.map((p) => `
      <div class="bar-row">
        <div class="bar-row-head">
          <span>${esc(p.package)}</span>
          <span class="muted">${p.classes.toLocaleString()}</span>
        </div>
        <div class="progress"><div style="width:${Math.max(2, (p.classes / maxCls) * 100)}%"></div></div>
      </div>
    `).join("");

    renderClassesList();
  }

  function renderClassesList() {
    const q = $("classSearch").value.trim().toLowerCase();
    const arr = state.data.dex.classes_sample.filter((c) => !q || c.toLowerCase().includes(q));
    $("classesList").innerHTML = arr.slice(0, 500).map((c) => `<div>${esc(c)}</div>`).join("")
      + (arr.length > 500 ? `<div class="muted" style="margin-top:6px;">… mostrando 500 de ${arr.length} clases</div>` : "");
  }

  function renderFiles() {
    const q = $("fileSearch").value.trim().toLowerCase();
    const cat = $("fileCatFilter").value;
    const rows = state.data.files.filter((f) => {
      if (cat !== "all" && f.category !== cat) return false;
      if (q && !f.path.toLowerCase().includes(q)) return false;
      return true;
    });
    const tb = $("filesTableBody");
    tb.innerHTML = rows.slice(0, 600).map((f) => `
      <tr class="clickable ${state.selectedFile === f.path ? "selected" : ""}" data-entry="${esc(f.path)}">
        <td>${esc(f.path)}</td>
        <td><span class="badge badge-neutral" style="border-color:${CAT_COLORS[f.category] || "#64748b"}66">${esc(f.category)}</span></td>
        <td class="num">${fmtBytes(f.compressed)}</td>
        <td class="num">${fmtBytes(f.size)}</td>
        <td class="num">${f.ratio}%</td>
      </tr>
    `).join("");
    if (rows.length > 600) {
      tb.innerHTML += `<tr><td colspan="5" class="muted">Mostrando primeros 600 de ${rows.length} archivos. Usa el buscador para filtrar.</td></tr>`;
    }
    tb.querySelectorAll("tr.clickable").forEach((tr) => {
      tr.addEventListener("click", () => previewEntry(tr.dataset.entry));
    });
  }

  async function previewEntry(entryPath) {
    state.selectedFile = entryPath;
    renderFiles();
    $("previewTitle").textContent = entryPath.split("/").pop();
    const dl = $("previewDownload");
    dl.href = `/api/entry?id=${encodeURIComponent(state.apkId)}&file=${encodeURIComponent(entryPath)}&download=1`;
    dl.classList.remove("hidden");
    $("previewContent").innerHTML = `<p class="muted">Cargando vista previa…</p>`;
    try {
      const res = await apiGet(`/api/preview?id=${encodeURIComponent(state.apkId)}&file=${encodeURIComponent(entryPath)}`);
      if (res.kind === "image") {
        $("previewContent").innerHTML = `
          <div class="muted" style="font-size:12px;">${esc(entryPath)} · ${fmtBytes(res.size)}</div>
          <img src="/api/entry?id=${encodeURIComponent(state.apkId)}&file=${encodeURIComponent(entryPath)}" alt="${esc(entryPath)}" />
        `;
      } else {
        $("previewContent").innerHTML = `
          ${res.raw_note || res.note ? `<p class="muted" style="font-size:12px;margin-top:0;">${esc(res.raw_note || res.note)}</p>` : ""}
          <pre class="code-viewer" style="max-height:520px;">${esc(res.content)}</pre>
        `;
      }
    } catch (e) {
      $("previewContent").innerHTML = `<p style="color:var(--crit);">Error: ${esc(e.message)}</p>`;
    }
  }

  function renderResources() {
    const d = state.data;
    $("localesView").innerHTML = `
      <div class="muted" style="margin-bottom:6px;">${d.app.locales.length} idiomas · Densidades: ${d.app.densities.join(", ") || "—"}</div>
      <div class="muted" style="margin-bottom:8px;">Pantallas: ${d.app.supports_screens.join(", ") || "—"}</div>
      <div class="locales-cloud">
        ${d.app.locales.map((l) => `<span class="locale-tag">${esc(l)}</span>`).join("")}
      </div>
    `;
    const labels = Object.entries(d.app.labels_by_locale || {});
    $("labelsView").innerHTML = labels.length ? labels.slice(0, 24).map(([k, v]) => `
      <div class="kv-item"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>
    `).join("") : `<p class="muted">Sin etiquetas traducidas adicionales.</p>`;
    renderStringsList();
  }

  function renderStringsList() {
    const d = state.data;
    const q = $("stringsSearch").value.trim().toLowerCase();
    const list = d.strings.sample.filter((s) => !q || s.toLowerCase().includes(q));
    $("stringsMeta").textContent = `Pool total en resources.arsc: ${d.strings.total_pool.toLocaleString()} entradas. Mostrando ${list.length} cadenas de texto.`;
    $("stringsList").innerHTML = list.slice(0, 250).map((s) => `<div class="string-row">${esc(s)}</div>`).join("");
  }

  function renderEmulatorTab() {
    const e = state.env;
    if (!e) return;
    const ramEl = $("envRamText");
    if (ramEl) ramEl.textContent = e.ram_gb ? `${e.ram_gb} GB` : "8 GB";
    const rows = [
      ["Android SDK", e.tools.sdk_root || "No encontrado", !!e.tools.sdk_root],
      ["Build-Tools (aapt2 / apksigner)", e.tools.build_tools_version || "No encontrado", !!e.tools.aapt2],
      ["Android CLI (android)", e.tools.android_cli ? "Instalado" : "No encontrado", !!e.tools.android_cli],
      ["ADB (platform-tools)", e.tools.adb ? "Instalado" : "No encontrado", !!e.tools.adb],
      ["Emulador Android", e.has_emulator ? "Instalado" : "Falta instalar", e.has_emulator],
      ["Imagen de sistema", (e.system_images && e.system_images.length) ? e.system_images.join(", ") : "Falta instalar", e.has_system_image],
    ];
    $("envStatusList").innerHTML = rows.map(([k, v, ok]) => `
      <div class="simple-row">
        <span>${esc(k)}</span>
        <span class="badge ${ok ? "badge-ok" : "badge-warn"}">${esc(v)}</span>
      </div>
    `).join("");

    // Topbar indicator dot
    const online = e.devices.filter((d) => d.state === "device");
    const hasRunningJob = (e.jobs || []).some((j) => j.status === "running");
    const dot = $("emuDot");
    dot.className = "status-dot" + (hasRunningJob ? " running" : online.length ? " online" : "");

    // Disable create if emulator/system-image missing
    const canEmu = e.has_emulator && e.has_system_image && !!e.tools.android_cli;
    $("btnCreateAvd").disabled = !canEmu || hasRunningJob;

    // AVDs control list
    const avdWrap = $("avdsControlList");
    if (e.avds && e.avds.length) {
      avdWrap.innerHTML = e.avds.map((a) => {
        const isOnline = a.status === "online";
        const name = a.name || a;
        return `
          <div class="avd-row">
            <div class="avd-meta">
              <strong>${esc(name)}</strong>
              <span>${isOnline ? `Encendido (${esc(a.serial || "online")})` : "Apagado"}${a.target ? ` · ${esc(a.target)}` : ""}</span>
            </div>
            <div class="avd-actions">
              <span class="badge ${isOnline ? "badge-ok" : "badge-neutral"}">${isOnline ? "Online" : "Offline"}</span>
              ${isOnline
                ? `<button class="btn btn-sm btn-danger" data-avd-stop="${esc(a.serial || name)}" ${hasRunningJob ? "disabled" : ""}>Detener</button>`
                : `<button class="btn btn-primary btn-sm" data-avd-start="${esc(name)}" ${hasRunningJob ? "disabled" : ""}>▶ Iniciar</button>`}
              <button class="btn btn-sm btn-danger" data-avd-remove="${esc(name)}" ${hasRunningJob || isOnline ? "disabled" : ""} title="Eliminar AVD">Eliminar</button>
            </div>
          </div>
        `;
      }).join("");
      avdWrap.querySelectorAll("[data-avd-start]").forEach((btn) => {
        btn.addEventListener("click", () => startEmulator(btn.dataset.avdStart));
      });
      avdWrap.querySelectorAll("[data-avd-stop]").forEach((btn) => {
        btn.addEventListener("click", () => stopEmulator(btn.dataset.avdStop));
      });
      avdWrap.querySelectorAll("[data-avd-remove]").forEach((btn) => {
        btn.addEventListener("click", () => removeEmulator(btn.dataset.avdRemove));
      });
    } else {
      avdWrap.innerHTML = `<p class="muted" style="margin:0;">${canEmu
        ? "No hay emuladores creados todavía. Selecciona un perfil abajo y pulsa <strong>+ Crear emulador</strong>."
        : "Instala primero <code>emulator</code> y una imagen de sistema con <code>setup-emulator.ps1</code>."}</p>`;
    }

    // Active job panel
    renderEmulatorJobs(e.jobs || []);

    // Target device selector & actions
    const sel = $("targetDeviceSelect");
    const prevSel = sel.value;
    if (online.length) {
      sel.disabled = false;
      sel.innerHTML = online.map((d) => {
        const label = d.avd_name ? `${d.serial} (${d.avd_name})` : d.serial;
        return `<option value="${esc(d.serial)}">${esc(label)}</option>`;
      }).join("");
      if (online.some((d) => d.serial === prevSel)) sel.value = prevSel;
    } else {
      sel.disabled = true;
      sel.innerHTML = `<option value="">Sin dispositivos activos</option>`;
    }
    $("btnInstallApk").disabled = !(online.length && state.apkId);
    $("btnCaptureScreen").disabled = !online.length;
    document.querySelectorAll("[data-keyevent]").forEach((b) => { b.disabled = !online.length; });

    const devHtml = [];
    if (e.devices.length) {
      e.devices.forEach((d) => devHtml.push(`
        <div class="simple-row">
          <div>
            <code>${esc(d.serial)}</code>
            ${d.avd_name ? `<span class="muted" style="margin-left:6px;font-size:11.5px;">${esc(d.avd_name)}</span>` : ""}
          </div>
          <span class="badge ${d.state === "device" ? "badge-ok" : "badge-warn"}">${esc(d.state)}</span>
        </div>
      `));
    } else {
      devHtml.push(`<p class="muted" style="margin:0;">No hay dispositivos físicos ni emuladores encendidos.</p>`);
    }
    $("devicesList").innerHTML = devHtml.join("");

    // ADB conflict warning banner
    const conflictEl = $("adbConflictBanner");
    if (conflictEl) {
      if (e.adb_conflict) {
        conflictEl.classList.remove("hidden");
        conflictEl.innerHTML = `<strong>Conflicto de ADB detectado</strong><p>${esc(e.adb_conflict.message)}</p>`;
      } else {
        conflictEl.classList.add("hidden");
      }
    }

    // Reference hint + commands
    $("emuHintText").innerHTML = canEmu
      ? `✅ <strong>Emulador e imagen de sistema listos.</strong> RAM del equipo: <strong>${esc(e.ram_gb ? `${e.ram_gb} GB` : "8 GB")}</strong>. Puedes crear e iniciar el emulador directamente arriba; ciérralo con <strong>Detener</strong> al terminar para liberar RAM.`
      : `Tu equipo no tiene aún <code>emulator</code> ni una imagen de sistema. RAM del equipo: <strong>${esc(e.ram_gb ? `${e.ram_gb} GB` : "8 GB")}</strong>. Ejecuta <code>setup-emulator.ps1</code> o los comandos inferiores.`;

    const apkPath = state.data ? state.data.file.path : "C:\\ruta\\app-debug.apk";
    const firstAvd = (e.avds && e.avds[0]) ? e.avds[0].name : "<nombre_avd>";
    $("emuCommands").textContent = [
      "# 1. Crear emulador (perfiles: small_phone, medium_phone, medium_tablet...)",
      "android emulator create medium_phone",
      "",
      "# 2. Listar e iniciar emulador",
      "android emulator list",
      `android emulator start ${firstAvd}`,
      "",
      "# 3. Instalar APK, capturar pantalla e inspeccionar árbol UI",
      `android install --apks="${apkPath}"`,
      "android screen capture --annotate --output captura.png",
      "android layout --pretty",
    ].join("\n");
  }

  function renderEmulatorJobs(jobs) {
    const card = $("emuJobCard");
    if (!jobs.length) {
      card.classList.add("hidden");
      return;
    }
    const latest = jobs[0];
    card.classList.remove("hidden");
    const titles = {
      create: `Creando emulador (${latest.target})`,
      start: `Iniciando emulador (${latest.target})`,
      stop: `Deteniendo emulador (${latest.target})`,
      remove: `Eliminando emulador (${latest.target})`,
    };
    $("emuJobTitle").textContent = titles[latest.action] || `Tarea: ${latest.action}`;
    const badge = $("emuJobBadge");
    if (latest.status === "running") {
      badge.className = "badge badge-info";
      badge.textContent = "En curso…";
      startJobPolling();
    } else if (latest.status === "completed") {
      badge.className = "badge badge-ok";
      badge.textContent = "Completado";
    } else {
      badge.className = "badge badge-crit";
      badge.textContent = "Error";
    }
    const lines = [...(latest.output || [])];
    if (latest.error) lines.push(`ERROR: ${latest.error}`);
    $("emuJobLog").textContent = lines.join("\n");
    $("emuJobLog").scrollTop = $("emuJobLog").scrollHeight;
  }

  function startJobPolling() {
    if (state.jobPollTimer) return;
    state.jobPollTimer = setInterval(async () => {
      try {
        const { jobs } = await apiGet("/api/emulator/jobs");
        if (state.env) state.env.jobs = jobs;
        renderEmulatorJobs(jobs);
        const stillRunning = jobs.some((j) => j.status === "running");
        if (!stillRunning) {
          clearInterval(state.jobPollTimer);
          state.jobPollTimer = null;
          await loadEnvStatus();
          const last = jobs[0];
          if (last) {
            showToast(
              last.status === "completed" ? `Tarea "${last.action}" completada` : `Error en "${last.action}": ${last.error || ""}`,
              last.status === "completed" ? "ok" : "error"
            );
          }
        }
      } catch {
        clearInterval(state.jobPollTimer);
        state.jobPollTimer = null;
      }
    }, 2000);
  }

  async function postEmuAction(endpoint, payload, msg) {
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || "No se pudo ejecutar la acción");
      showToast(msg, "ok");
      if (state.env) {
        state.env.jobs = [json.job, ...(state.env.jobs || [])];
      }
      renderEmulatorTab();
      startJobPolling();
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  function createEmulator() {
    const profile = $("emuProfileSelect").value;
    postEmuAction("/api/emulator/create", { profile }, `Creando AVD (${profile})…`);
  }

  function startEmulator(name) {
    const cold = $("chkEmuCold").checked;
    const headless = $("chkEmuHeadless").checked;
    const no_boot_anim = $("chkEmuNoBootAnim") ? $("chkEmuNoBootAnim").checked : true;
    const gpu = $("emuGpuSelect") ? $("emuGpuSelect").value : "swiftshader_indirect";
    postEmuAction(
      "/api/emulator/start",
      { device: name, cold, headless, no_boot_anim, gpu },
      `Iniciando ${name} (GPU: ${gpu})…`
    );
  }

  function stopEmulator(target) {
    postEmuAction("/api/emulator/stop", { device: target }, `Deteniendo ${target}…`);
  }

  function removeEmulator(name) {
    if (!confirm(`¿Seguro que quieres eliminar el emulador "${name}"?`)) return;
    postEmuAction("/api/emulator/remove", { device: name }, `Eliminando ${name}…`);
  }

  async function captureScreen() {
    const serial = $("targetDeviceSelect").value;
    if (!serial) return;
    const wrap = $("emuScreenWrap");
    wrap.innerHTML = `<p class="muted" style="margin:0;">Capturando pantalla de ${esc(serial)}…</p>`;
    try {
      const url = `/api/emulator/screenshot?serial=${encodeURIComponent(serial)}&t=${Date.now()}`;
      const res = await fetch(url);
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.error || `Error ${res.status}`);
      }
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      wrap.innerHTML = `<img src="${objUrl}" alt="Captura de ${esc(serial)}" />`;
    } catch (e) {
      wrap.innerHTML = `<p style="color:var(--crit);margin:0;">Error capturando pantalla: ${esc(e.message)}</p>`;
    }
  }

  async function sendKeyEvent(key) {
    const serial = $("targetDeviceSelect").value;
    if (!serial) return;
    try {
      const res = await fetch("/api/emulator/keyevent", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ serial, key }),
      });
      if (!res.ok) throw new Error("No se pudo enviar la tecla");
      setTimeout(captureScreen, 500);
    } catch (e) {
      showToast(e.message, "error");
    }
  }

  async function installOnDevice() {
    if (!state.apkId || !state.env) return;
    const serial = $("targetDeviceSelect").value;
    if (!serial) return;
    setLoading(true, `Instalando y abriendo APK en ${serial}…`);
    try {
      const res = await fetch("/api/install", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: state.apkId, serial, launch: true }),
      });
      const json = await res.json();
      const log = $("installLog");
      log.classList.remove("hidden");
      log.textContent = [json.output, json.launch_output].filter(Boolean).join("\n\n");
      if (!res.ok) throw new Error(json.error || "Falló la instalación");
      showToast("APK instalado y ejecutado en el dispositivo", "ok");
      setTimeout(captureScreen, 1500);
    } catch (e) {
      showToast(e.message, "error");
    } finally {
      setLoading(false);
    }
  }

  // Event wiring
  function bindEvents() {
    $("apkFileInput").addEventListener("change", (ev) => {
      const f = ev.target.files?.[0];
      if (f) uploadAndAnalyze(f);
      ev.target.value = "";
    });
    $("btnLoadPath").addEventListener("click", () => analyzeByPath($("pathInput").value));
    $("pathInput").addEventListener("keydown", (e) => { if (e.key === "Enter") analyzeByPath($("pathInput").value); });
    $("btnRefreshApks").addEventListener("click", loadLocalApks);
    $("btnRefreshEnv").addEventListener("click", loadEnvStatus);
    $("btnCreateAvd").addEventListener("click", createEmulator);
    $("btnCaptureScreen").addEventListener("click", captureScreen);
    $("btnInstallApk").addEventListener("click", installOnDevice);
    $("btnQuickEmu").addEventListener("click", () => {
      const emuBtn = $("tabsNav").querySelector('[data-tab="emulator"]');
      if (emuBtn) emuBtn.click();
      loadEnvStatus();
    });
    document.querySelectorAll("[data-keyevent]").forEach((btn) => {
      btn.addEventListener("click", () => sendKeyEvent(btn.dataset.keyevent));
    });

    $("btnSwitchApk").addEventListener("click", () => {
      $("inspectorView").classList.add("hidden");
      $("loaderView").classList.remove("hidden");
      loadLocalApks();
    });

    $("btnExportMd").addEventListener("click", () => {
      if (state.apkId) window.location.href = `/api/report?id=${encodeURIComponent(state.apkId)}&format=md`;
    });
    $("btnExportJson").addEventListener("click", () => {
      if (state.apkId) window.location.href = `/api/report?id=${encodeURIComponent(state.apkId)}&format=json`;
    });

    // Drag & Drop
    const dz = $("dropzone");
    ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    }));
    ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
    }));
    dz.addEventListener("drop", (e) => {
      const f = e.dataTransfer?.files?.[0];
      if (f) uploadAndAnalyze(f);
    });

    // Tabs
    $("tabsNav").querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("tabsNav").querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        $(`tab-${btn.dataset.tab}`).classList.add("active");
      });
    });

    // Manifest mode + search + copy
    document.querySelectorAll("[data-manifest-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-manifest-mode]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.manifestMode = btn.dataset.manifestMode;
        renderManifest();
      });
    });
    $("manifestSearch").addEventListener("input", renderManifest);
    $("btnCopyManifest").addEventListener("click", async () => {
      const txt = state.manifestMode === "xml" ? state.data?.manifest.xml : state.data?.manifest.raw_tree;
      if (txt) {
        await navigator.clipboard.writeText(txt);
        showToast("Manifiesto copiado al portapapeles", "ok");
      }
    });

    // Permissions filters
    $("permSearch").addEventListener("input", renderPermissions);
    $("permRiskFilters").querySelectorAll(".chip").forEach((c) => {
      c.addEventListener("click", () => {
        $("permRiskFilters").querySelectorAll(".chip").forEach((x) => x.classList.remove("active"));
        c.classList.add("active");
        state.permRisk = c.dataset.risk;
        renderPermissions();
      });
    });

    // Components filters
    $("compSearch").addEventListener("input", renderComponents);
    $("compTypeFilters").querySelectorAll(".chip").forEach((c) => {
      c.addEventListener("click", () => {
        $("compTypeFilters").querySelectorAll(".chip").forEach((x) => x.classList.remove("active"));
        c.classList.add("active");
        state.compType = c.dataset.ctype;
        renderComponents();
      });
    });

    // Classes, files, strings
    $("classSearch").addEventListener("input", renderClassesList);
    $("fileSearch").addEventListener("input", renderFiles);
    $("fileCatFilter").addEventListener("change", renderFiles);
    $("stringsSearch").addEventListener("input", renderStringsList);
  }

  bindEvents();
  loadLocalApks();
})();
