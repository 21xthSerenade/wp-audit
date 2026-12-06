/* wp-audit GUI — vanilla JS, no framework, no external requests.
   Every view reads live data from the local /api/* endpoints. */
(function () {
  "use strict";
  var SECTIONS = [
    ["dashboard", "Dashboard", "Db"],
    ["audit", "Audit", "Au"],
    ["results", "Results", "Re"],
    ["ledger", "Ledger", "Le"],
    ["hunt", "Hunt", "Hu"],
    ["lab", "Lab", "Lb"],
    ["corpus", "Corpus", "Co"],
    ["settings", "Settings", "Se"],
  ];
  var SEVERITIES = ["low", "medium", "high", "critical", "zero-day"];
  var currentView = "dashboard";
  var currentJobId = null;
  var pollTimer = null;
  var preset = "full";
  var selectedCategory = "high";
  var shortlistPicks = [];
  var findingDocs = null;

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function api(path, opts) {
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (data) {
        if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
        return data;
      });
    });
  }
  function post(path, body) {
    return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  }
  function badge(text, cls) { return '<span class="badge ' + (cls || "grey") + '">' + esc(text) + "</span>"; }
  function sevBadge(sev) { return badge(sev, sev === "zero-day" ? "zero-day" : sev); }

  /* -- navigation ---------------------------------------------------- */
  function buildNav() {
    var html = SECTIONS.map(function (s) {
      return '<button class="nav-btn" type="button" data-nav="' + s[0] + '"><span class="nav-ico">' + s[2] + '</span><span class="nav-text">' + s[1] + "</span></button>";
    }).join("");
    $("desktopNav").innerHTML = html;
    $("mobileNav").innerHTML = html;
    document.querySelectorAll("[data-nav]").forEach(function (el) {
      el.addEventListener("click", function () { showView(el.getAttribute("data-nav")); });
    });
  }
  function showView(name) {
    currentView = name;
    document.querySelectorAll(".view").forEach(function (v) { v.classList.remove("active"); });
    var view = $("view-" + name);
    if (view) view.classList.add("active");
    document.querySelectorAll(".nav-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-nav") === name);
    });
    $("mainScroll").scrollTop = 0;
    if (name === "dashboard") loadDashboard();
    if (name === "results") loadResults();
    if (name === "ledger") loadLedger();
    if (name === "hunt") { loadHuntCategories(); loadQueue(); }
    if (name === "lab") loadLab();
    if (name === "corpus") loadCorpus();
    if (name === "settings") loadSettings();
  }

  /* -- theme ---------------------------------------------------------- */
  function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    $("themeBtn").textContent = theme;
    try { localStorage.setItem("wp-audit-theme", theme); } catch (e) { /* private mode */ }
  }
  $("themeBtn").addEventListener("click", function () {
    var next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    setTheme(next);
  });
  try {
    var saved = localStorage.getItem("wp-audit-theme");
    if (saved === "light" || saved === "dark") setTheme(saved);
  } catch (e) { /* ignore */ }

  /* -- dashboard ------------------------------------------------------ */
  function loadDashboard() {
    api("/api/dashboard").then(function (d) {
      var b = d.scoreboard || {};
      var bySev = b.findings_by_severity || {};
      $("scoreCards").innerHTML =
        statCard("Audits run", b.audits_total || 0) +
        statCard("Findings", b.findings_total || 0) +
        statCard("Parked in ledger", b.ledger_total || 0) +
        statCard("Changelog credits", b.credits_total || 0);
      $("severityBreakdown").innerHTML = SEVERITIES.concat(["unknown"]).map(function (sev) {
        return '<div class="row" style="justify-content:space-between"><span>' + sevBadge(sev) + '</span><span class="mono">' + (bySev[sev] || 0) + "</span></div>";
      }).join("");
      $("scoreMeta").textContent = "Clean: " + (b.audits_clean || 0) + " · with findings: " + (b.audits_with_findings || 0) +
        " · hit rate: " + Math.round(b.hit_rate || 0) + "% · streak: " + (b.streak || 0) + " days · score: " + (b.audit_score || 0);
      $("recentAudits").innerHTML = (d.recent_audits || []).length ? (d.recent_audits || []).map(function (a) {
        return '<div class="list-item" data-slug="' + esc(a.slug) + '"><div><div class="title">' + esc(a.slug) + ' <span class="mono">' + esc(a.version || "") + '</span></div>' +
          '<div class="meta">' + (a.findings || 0) + " findings</div></div>" + badge(a.verdict || "?", verdictClass(a.verdict)) + "</div>";
      }).join("") : '<p class="muted">No audits yet — run one from the Audit screen.</p>';
      document.querySelectorAll("#recentAudits .list-item").forEach(function (el) {
        el.addEventListener("click", function () { showView("results"); openTarget(el.getAttribute("data-slug")); });
      });
      var lab = d.lab || {};
      $("labChip").textContent = "lab: " + (lab.up ? "up" : "down");
      $("labChip").className = "pill-btn " + (lab.up ? "health-ok" : "health-bad");
      $("brandSub").textContent = "local web GUI · v" + (d.version || "");
    }).catch(function (e) { $("recentAudits").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function statCard(label, value) {
    return '<div class="card"><div class="stat-num">' + esc(value) + '</div><div class="stat-label">' + esc(label) + "</div></div>";
  }
  function verdictClass(v) {
    v = String(v || "").toUpperCase();
    if (v.indexOf("NO-FINDING") >= 0 || v === "CLEAN") return "green";
    if (v.indexOf("PARK") >= 0) return "medium";
    if (v.indexOf("SUBMIT") >= 0) return "critical";
    return "grey";
  }

  /* -- audit runner ---------------------------------------------------- */
  document.querySelectorAll(".preset-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      preset = btn.getAttribute("data-preset");
      document.querySelectorAll(".preset-btn").forEach(function (b) { b.classList.toggle("active", b === btn); });
    });
  });
  document.querySelector('.preset-btn[data-preset="full"]').classList.add("active");
  $("lookupBtn").addEventListener("click", function () {
    var slug = $("auditSlug").value.trim().toLowerCase();
    if (!slug) { $("lookupInfo").textContent = "Type a slug first."; return; }
    $("lookupInfo").textContent = "Looking up…";
    api("/api/lookup?slug=" + encodeURIComponent(slug) + "&kind=" + encodeURIComponent($("auditKind").value))
      .then(function (m) {
        $("lookupInfo").innerHTML = "Latest: <span class='mono'>" + esc(m.version || "?") + "</span> · " +
          esc(m.active_installs || "?") + " installs · profiles: " + (m.profiles || []).map(function (p) { return '<span class="chip">' + esc(p) + "</span>"; }).join("");
      })
      .catch(function (e) { $("lookupInfo").textContent = "Lookup failed: " + e.message; });
  });
  $("startAuditBtn").addEventListener("click", function () {
    $("auditError").textContent = "";
    post("/api/jobs", {
      slug: $("auditSlug").value.trim().toLowerCase(),
      kind: $("auditKind").value,
      preset: preset,
      lab_url: $("labUrlInput").value.trim(),
      dry_run: $("dryRunChk").checked,
      static_only: $("staticOnlyChk").checked,
    }).then(function (job) {
      currentJobId = job.id;
      $("cancelAuditBtn").disabled = false;
      $("auditTerminal").textContent = "";
      $("auditVerdictCard").innerHTML = "";
      startPolling();
    }).catch(function (e) { $("auditError").textContent = e.message; });
  });
  $("cancelAuditBtn").addEventListener("click", function () {
    if (!currentJobId) return;
    post("/api/jobs/cancel", { id: currentJobId }).catch(function () { /* already finished */ });
  });
  function startPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(pollJob, 1000);
    pollJob();
  }
  function pollJob() {
    if (!currentJobId) return;
    api("/api/jobs/" + currentJobId + "?tail=200").then(function (job) {
      $("jobStatus").textContent = job.status;
      $("probeCounter").textContent = "probes: " + (job.probes_run == null ? "—" : job.probes_run + " / " + (job.probes_planned == null ? "?" : job.probes_planned));
      $("etaCounter").textContent = "ETA: " + (job.eta_seconds == null ? "—" : job.eta_seconds + "s");
      var stage = job.stage || 0;
      for (var i = 1; i <= 4; i++) {
        var el = $("stg-" + i);
        el.className = "stage" + (i < stage || (stage === 4 && job.status === "done") ? " done" : (i === stage ? " active" : ""));
      }
      var planned = job.probes_planned || 0, run = job.probes_run || 0;
      $("auditProgressFill").style.width = planned ? Math.min(100, Math.round(run / planned * 100)) + "%" : (job.status === "done" ? "100%" : "0%");
      $("auditTerminal").textContent = (job.log || []).join("\n");
      $("auditTerminal").scrollTop = $("auditTerminal").scrollHeight;
      if (job.status === "done" || job.status === "failed" || job.status === "cancelled") {
        clearInterval(pollTimer); pollTimer = null;
        $("cancelAuditBtn").disabled = true;
        $("auditVerdictCard").innerHTML = '<div class="notice">' + esc("Job " + job.status + (job.verdict ? " · verdict: " + job.verdict : "") + (job.error ? " · " + job.error : "")) + "</div>" +
          (job.slug ? '<button class="btn secondary" type="button" onclick="document.querySelector(\'[data-nav=results]\').click()">Open results for ' + esc(job.slug) + "</button>" : "");
      }
    }).catch(function (e) { $("jobStatus").textContent = "poll error: " + e.message; });
  }

  /* -- results ---------------------------------------------------------- */
  var allTargets = [];
  $("resultsFilter").addEventListener("input", renderTargets);
  function loadResults() {
    api("/api/results").then(function (d) {
      allTargets = d.targets || [];
      renderTargets();
    }).catch(function (e) { $("resultsTargetList").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function renderTargets() {
    var q = ($("resultsFilter").value || "").toLowerCase();
    var list = allTargets.filter(function (t) { return !q || t.slug.indexOf(q) >= 0; });
    $("resultsTargetList").innerHTML = list.length ? list.map(function (t) {
      return '<div class="list-item" data-slug="' + esc(t.slug) + '"><div><div class="title">' + esc(t.slug) + '</div><div class="meta">' +
        Object.keys(t.by_severity || {}).map(function (s) { return s + ": " + (t.by_severity[s] || []).length; }).join(" · ") +
        '</div></div>' + badge(String(t.total) + " findings", t.total ? "critical" : "green") + "</div>";
    }).join("") : '<p class="muted">No results yet — results folders appear here after an audit with findings.</p>';
    document.querySelectorAll("#resultsTargetList .list-item").forEach(function (el) {
      el.addEventListener("click", function () { openTarget(el.getAttribute("data-slug")); });
    });
  }
  function openTarget(slug) {
    api("/api/results/" + encodeURIComponent(slug)).then(function (t) {
      $("resultsDetailCard").hidden = false;
      $("resultsDetailTitle").textContent = "Findings: " + slug;
      var groups = t.by_severity || {};
      var html = Object.keys(groups).length ? Object.keys(groups).map(function (sev) {
        return "<h3 style='margin-top:10px'>" + sevBadge(sev) + "</h3>" + groups[sev].map(function (f) {
          return '<div class="list-item" data-slug="' + esc(slug) + '" data-sev="' + esc(sev) + '" data-fid="' + esc(f.id) + '"><div><div class="title mono">' + esc(f.id) + '</div><div class="meta">' +
            Object.keys(f.docs || {}).filter(function (k) { return f.docs[k]; }).join(", ") + "</div></div><span>›</span></div>";
        }).join("");
      }).join("") : '<p class="muted">No findings recorded for this target.</p>';
      api("/api/coverage/" + encodeURIComponent(slug)).then(function (c) {
        html += '<div class="notice">' + esc(c.statement) + "</div>";
        $("resultsDetail").innerHTML = html;
        bindFindingItems();
      }).catch(function () { $("resultsDetail").innerHTML = html; bindFindingItems(); });
      // Also show the audit history for this target.
      api("/api/audits/" + encodeURIComponent(slug)).then(function (a) {
        var h = '<h3 style="margin-top:14px">Audit history</h3>' + (a.audits || []).map(function (row) {
          return '<div class="list-item"><div><div class="title">' + esc(row.dir) + '</div><div class="meta">' + esc(row.version) + "</div></div>" + badge(row.verdict || "?", verdictClass(row.verdict)) + "</div>";
        }).join("");
        $("resultsDetail").innerHTML += h;
      }).catch(function () { /* no audit history */ });
    }).catch(function (e) { $("resultsDetail").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function bindFindingItems() {
    document.querySelectorAll("#resultsDetail .list-item[data-fid]").forEach(function (el) {
      el.addEventListener("click", function () {
        openFinding(el.getAttribute("data-slug"), el.getAttribute("data-sev"), el.getAttribute("data-fid"));
      });
    });
  }
  function openFinding(slug, sev, fid) {
    api("/api/results/" + encodeURIComponent(slug) + "/" + encodeURIComponent(sev) + "/" + encodeURIComponent(fid)).then(function (f) {
      findingDocs = f.docs || {};
      $("findingDetailCard").hidden = false;
      $("findingDetailTitle").textContent = slug + " · " + fid;
      var d = f.decision || {};
      var gate = (f.gate || []).map(function (g) {
        return '<div class="row" style="justify-content:space-between"><span>' + esc(g.label || g.item || "?") + '</span>' + badge(g.result || "?", (g.result || "").toUpperCase() === "PASS" ? "green" : "medium") + "</div>";
      }).join("");
      var draft = f.draft_check;
      var draftHtml = draft ? '<div style="margin-top:8px"><strong>Patchstack draft validator:</strong> ' + (draft.valid ? badge("valid", "green") : badge("missing: " + (draft.missing || []).join(", "), "medium")) +
        (draft.issues || []).map(function (i) { return '<div class="meta">' + esc(i.field) + ": " + esc(i.reason) + "</div>"; }).join("") + "</div>" : "";
      $("findingMeta").innerHTML =
        '<div class="row">' + sevBadge(sev) + badge("CVSS " + (f.cvss_score == null ? "?" : f.cvss_score), "grey") +
        badge("gate: " + (d.decision || "?"), verdictClass(d.decision)) + "</div>" +
        '<p class="muted mono" style="margin-top:6px">' + esc(f.cvss_vector || "") + "</p>" +
        '<p style="margin-top:6px">' + esc(d.rationale || "") + "</p>" + gate + draftHtml;
      var tabs = ["poc.md", "documentation.md", "manual-test.md", "technique.md", "patchstack-draft.md"];
      $("findingTabs").innerHTML = tabs.map(function (t) {
        return '<button class="tab-btn" type="button" data-doc="' + t + '">' + t + "</button>";
      }).join("");
      document.querySelectorAll("#findingTabs .tab-btn").forEach(function (b) {
        b.addEventListener("click", function () {
          document.querySelectorAll("#findingTabs .tab-btn").forEach(function (x) { x.classList.remove("active"); });
          b.classList.add("active");
          $("findingDoc").textContent = findingDocs[b.getAttribute("data-doc")] || "(not present)";
        });
      });
      var first = document.querySelector('#findingTabs .tab-btn');
      if (first) first.click();
      $("findingDetailCard").scrollIntoView({ behavior: "smooth", block: "start" });
    }).catch(function (e) { $("findingDoc").textContent = "Failed to load finding: " + e.message; });
  }

  /* -- ledger ----------------------------------------------------------- */
  function loadLedger() {
    api("/api/ledger").then(function (d) {
      $("ledgerPath").textContent = "Ledger: " + (d.path || "(not found)") + (d.note ? " — " + d.note : "");
      $("ledgerTable").innerHTML = (d.entries || []).length ? '<table><thead><tr><th>#</th><th>Title</th><th>Severity</th><th>Status</th></tr></thead><tbody>' +
        (d.entries || []).map(function (e) {
          return '<tr data-id="' + e.id + '"><td class="mono">' + e.id + '</td><td>' + esc(e.title) + '</td><td class="mono">' + esc(e.severity) + '</td><td>' + badge(e.status, e.status === "PARKED" ? "medium" : "grey") + "</td></tr>";
        }).join("") + "</tbody></table>" : '<p class="muted">Ledger is empty.</p>';
      document.querySelectorAll("#ledgerTable tr[data-id]").forEach(function (tr) {
        tr.addEventListener("click", function () {
          api("/api/ledger/" + tr.getAttribute("data-id")).then(function (e) {
            $("ledgerEntry").hidden = false;
            $("ledgerEntry").textContent = e.text || "";
          }).catch(function (err) { $("ledgerEntry").textContent = err.message; });
        });
      });
    }).catch(function (e) { $("ledgerTable").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }

  /* -- hunt / queue ------------------------------------------------------ */
  function loadHuntCategories() {
    api("/api/hunt/categories").then(function (d) {
      $("categoryRow").innerHTML = (d.categories || []).map(function (c) {
        return '<button class="pill-btn cat-btn" type="button" data-cat="' + c.key + '">' + esc(c.label) + "</button>";
      }).join("");
      document.querySelectorAll(".cat-btn").forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-cat") === selectedCategory);
        b.addEventListener("click", function () {
          selectedCategory = b.getAttribute("data-cat");
          document.querySelectorAll(".cat-btn").forEach(function (x) { x.classList.toggle("active", x === b); });
        });
      });
      $("focusRow").innerHTML = SEVERITIES.map(function (s) {
        return '<label style="margin:0"><input type="checkbox" class="focus-chk" data-sev="' + s + '" checked style="width:auto" /> ' + s + "</label>";
      }).join("");
    }).catch(function (e) { $("shortlistError").textContent = e.message; });
  }
  $("buildShortlistBtn").addEventListener("click", function () {
    $("shortlistError").textContent = "";
    $("shortlistTable").innerHTML = "<p class='muted'>Generating shortlist — this runs the real hunt engine (wordpress.org lookups)…</p>";
    var focus = {};
    document.querySelectorAll(".focus-chk").forEach(function (c) { focus[c.getAttribute("data-sev")] = c.checked; });
    post("/api/hunt/shortlist", {
      category: selectedCategory,
      count: parseInt($("shortlistCount").value, 10),
      kind: $("shortlistKind").value,
      cold_only: $("coldOnlyChk").checked,
      focus: focus,
    }).then(function (r) {
      shortlistPicks = r.picks || [];
      $("shortlistMeta").textContent = "File: " + (r.file || "") + " · evaluated: " + (r.evaluated || 0) + " · pages: " + (r.pages_scanned || 0) + " · skipped by dedupe: " + ((r.flags || {}).dedupe_skipped || 0);
      $("shortlistTable").innerHTML = shortlistPicks.length ? '<table><thead><tr><th></th><th>Slug</th><th>Installs</th><th>Type</th><th>Severity</th><th>Profile</th><th>Updated</th><th>Patched</th></tr></thead><tbody>' +
        shortlistPicks.map(function (p, i) {
          return '<tr><td><input type="checkbox" class="pick-chk" data-i="' + i + '" checked style="width:auto" /></td><td class="mono">' + esc(p.slug) + '</td><td class="mono">' + esc(p.installs) + '</td><td>' + esc(p.type || "") + '</td><td class="mono">' + esc(p.max_cve_cvss == null ? "—" : p.max_cve_cvss) + '</td><td>' +
            (p.profiles || []).map(function (pr) { return '<span class="chip">' + esc(pr) + "</span>"; }).join("") + '</td><td class="mono">' + esc(p.last_updated || "") + '</td><td class="mono">' + esc(p.patched == null ? "—" : p.patched) + "</td></tr>";
        }).join("") + "</tbody></table>" : '<p class="muted">No picks — the pool is exhausted or every candidate was skipped by dedupe.</p>';
      $("addToQueueBtn").disabled = !shortlistPicks.length;
    }).catch(function (e) { $("shortlistError").textContent = e.message; $("shortlistTable").innerHTML = ""; });
  });
  $("addToQueueBtn").addEventListener("click", function () {
    var slugs = [];
    document.querySelectorAll(".pick-chk:checked").forEach(function (c) {
      var p = shortlistPicks[parseInt(c.getAttribute("data-i"), 10)];
      if (p) slugs.push(p.slug);
    });
    post("/api/hunt/shortlist/add-to-queue", { slugs: slugs }).then(function (r) {
      $("shortlistMeta").textContent = "Added to queue, grouped by profile: " + Object.keys(r.groups || {}).map(function (g) { return g + " (" + r.groups[g].length + ")"; }).join(", ");
      loadQueue();
    }).catch(function (e) { $("shortlistError").textContent = e.message; });
  });
  function loadQueue() {
    api("/api/queue").then(function (q) {
      $("queueList").innerHTML = (q.items || []).length ? (q.items || []).map(function (it, i) {
        return '<div class="list-item"><div><div class="title">' + it.position + ". " + esc(it.slug) + '</div><div class="meta">' + esc(it.status || "") +
          (it.already_audited ? " · already audited " + esc(it.audited_version || "") : "") + '</div><div>' +
          (it.profiles || []).map(function (p) { return '<span class="chip">' + esc(p) + "</span>"; }).join("") + '</div></div>' +
          '<span class="row" style="flex:0 0 auto"><button class="btn small secondary" type="button" data-move="' + i + '" data-dir="-1">↑</button>' +
          '<button class="btn small secondary" type="button" data-move="' + i + '" data-dir="1">↓</button>' +
          '<button class="btn small danger" type="button" data-remove="' + esc(it.slug) + '">remove</button></span></div>';
      }).join("") : '<p class="muted">Queue is empty.</p>';
      document.querySelectorAll("#queueList [data-remove]").forEach(function (b) {
        b.addEventListener("click", function () {
          post("/api/queue", { action: "remove", slugs: [b.getAttribute("data-remove")] }).then(loadQueue).catch(function (e) { alert(e.message); });
        });
      });
      document.querySelectorAll("#queueList [data-move]").forEach(function (b) {
        b.addEventListener("click", function () {
          var idx = parseInt(b.getAttribute("data-move"), 10), dir = parseInt(b.getAttribute("data-dir"), 10);
          var order = (q.items || []).map(function (it) { return it.slug; });
          var j = idx + dir;
          if (j < 0 || j >= order.length) return;
          var tmp = order[idx]; order[idx] = order[j]; order[j] = tmp;
          post("/api/queue", { action: "reorder", order: order }).then(loadQueue).catch(function (e) { alert(e.message); });
        });
      });
    }).catch(function (e) { $("queueList").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  $("queueAddBtn").addEventListener("click", function () {
    var slugs = $("queueAddInput").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
    if (!slugs.length) return;
    post("/api/queue", { action: "add", slugs: slugs }).then(function () { $("queueAddInput").value = ""; loadQueue(); }).catch(function (e) { alert(e.message); });
  });
  $("roundReportBtn").addEventListener("click", function () {
    post("/api/queue/round-report", {}).then(function (r) {
      $("roundReportOut").hidden = false;
      $("roundReportOut").textContent = r.markdown || "";
    }).catch(function (e) { alert(e.message); });
  });

  /* -- lab --------------------------------------------------------------- */
  function loadLab() {
    api("/api/lab").then(function (d) {
      var s = d.status || {};
      $("labStatus").innerHTML =
        row("Lab URL", '<span class="mono">' + esc(d.lab_url || "") + "</span>") +
        row("HTTP", s.http ? '<span class="mono">' + esc(s.http) + "</span>" : '<span class="health-bad">unreachable</span>') +
        row("WordPress", s.wordpress ? '<span class="health-ok">up</span>' : '<span class="health-bad">down</span>') +
        row("MariaDB", s.mariadb == null ? "unknown" : (s.mariadb ? '<span class="health-ok">running</span>' : '<span class="health-bad">not running</span>')) +
        row("PHP", s.php == null ? "unknown" : (s.php ? '<span class="health-ok">running</span>' : '<span class="health-bad">not running</span>'));
      $("labProfile").innerHTML =
        row("Detected profile", (d.detected_profile || []).map(function (p) { return '<span class="chip">' + esc(p) + "</span>"; }).join("") || "none") +
        row("For next queued target", '<span class="mono">' + esc(d.detected_for || "—") + "</span>") +
        row("Allow multisite auto", d.allow_multisite_auto ? '<span class="health-ok">ON</span>' : '<span class="health-warn">OFF (asks first)</span>') +
        '<p class="muted" style="margin-top:8px">' + esc(d.multisite_note || "") + "</p>";
      $("labProfiles").innerHTML = (d.profiles || []).map(function (p) {
        return '<div class="card" style="margin-bottom:8px"><h3 class="mono">' + esc(p.name) + '</h3><p class="muted">' + esc(p.description || "") + '</p>' +
          (p.plan || []).map(function (line) { return '<div class="mono" style="font-size:12px">' + esc(line) + "</div>"; }).join("") + "</div>";
      }).join("") || '<p class="muted">No profiles available.</p>';
      var info = d.info || {};
      $("labInfo").innerHTML =
        row("WordPress", '<span class="mono">' + esc(info.wp_version || "unknown") + "</span>") +
        row("PHP", '<span class="mono">' + esc(info.php_version || "unknown") + "</span>") +
        row("wp-cli", info.wp_cli ? '<span class="health-ok">present</span>' : '<span class="health-warn">missing</span>') +
        (info.errors || []).map(function (e) { return '<p class="error-text">' + esc(e) + "</p>"; }).join("");
    }).catch(function (e) { $("labStatus").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function row(k, v) { return '<div class="row" style="justify-content:space-between"><span>' + esc(k) + "</span><span>" + v + "</span></div>"; }
  $("doctorBtn").addEventListener("click", function () {
    $("doctorOut").innerHTML = "<p class='muted'>Running doctor…</p>";
    api("/api/lab/doctor").then(function (d) {
      var s = d.summary || {};
      $("doctorOut").innerHTML = "<p><strong>Summary:</strong> " + (s.ok || 0) + " OK · " + (s.warn || 0) + " WARN · " + (s.fail || 0) + " FAIL</p>" +
        (d.checks || []).map(function (c) {
          return '<div class="row" style="justify-content:space-between"><span>[' + esc((c.status || "").toUpperCase()) + "] " + esc(c.name) + '</span><span class="muted">' + esc(c.detail || "") + "</span></div>";
        }).join("");
    }).catch(function (e) { $("doctorOut").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  });

  /* -- corpus -------------------------------------------------------------- */
  function loadCorpus() {
    api("/api/corpus").then(function (d) {
      var c = d.corpus || {};
      $("corpusStats").innerHTML =
        row("CVE records", '<span class="mono">' + esc(c.total || 0) + "</span>") +
        row("CVE ids", '<span class="mono">' + esc(c.cve_ids || 0) + "</span>") +
        row("Tiers", '<span class="mono">' + esc(JSON.stringify(c.tiers || {})) + "</span>") +
        row("Derived files", '<span class="mono">' + esc(JSON.stringify(d.derived || {})) + "</span>") +
        (d.integrity ? row("Integrity manifest", '<span class="mono">' + esc(JSON.stringify(d.integrity).slice(0, 200)) + "</span>") : "");
      var f = d.freshness || {};
      $("corpusFresh").innerHTML = (f.files ? Object.keys(f.files).map(function (name) {
        var info = f.files[name];
        return row(name, '<span class="mono">' + info.days_old + " days old" + (info.stale ? " (stale)" : "") + "</span>");
      }).join("") : '<p class="muted">' + esc(f.error || "no freshness data") + "</p>") +
        (f.stale_files && f.stale_files.length ? '<p class="error-text">Stale: ' + esc(f.stale_files.join(", ")) + "</p>" : "");
    }).catch(function (e) { $("corpusStats").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  $("updateDbBtn").addEventListener("click", function () {
    $("updateDbOut").textContent = "update-db running in the background…";
    post("/api/corpus/update-db", {}).then(function (job) {
      var id = job.id;
      var t = setInterval(function () {
        api("/api/jobs/" + id).then(function (j) {
          if (j.status === "done" || j.status === "failed") {
            clearInterval(t);
            var r = j.result || {};
            $("updateDbOut").textContent = "update-db " + j.status + ": before " + ((r.before || {}).total || "?") + " CVEs → after " + ((r.after || {}).total || "?") + " CVEs" + (j.error ? " · " + j.error : "");
            loadCorpus();
          }
        }).catch(function () { clearInterval(t); });
      }, 2000);
    }).catch(function (e) { $("updateDbOut").textContent = e.message; });
  });

  /* -- settings ------------------------------------------------------------ */
  function loadSettings() {
    api("/api/settings").then(function (s) {
      $("settingsFocusRow").innerHTML = SEVERITIES.map(function (sev) {
        var on = (s.severity_focus || {})[sev];
        return '<label style="margin:0"><input type="checkbox" class="settings-focus-chk" data-sev="' + sev + '" ' + (on ? "checked" : "") + ' style="width:auto" /> ' + sev + "</label>";
      }).join("");
      $("settingsLang").value = s.language || "en";
      $("settingsTactics").value = s.tactics_budget || 50000;
      $("settingsGuiPort").value = s.gui_port || 8765;
      $("settingsGuiTheme").value = s.gui_theme || "dark";
      $("settingsAutodelete").value = s.telegram_autodelete_seconds || 0;
      $("settingsLabUrl").value = s.lab_url || "";
      $("settingsRateLimit").checked = !!s.rate_limit;
      $("settingsMultisiteAuto").checked = !!s.allow_multisite_auto;
      $("settingsTelegram").textContent = "Telegram: " + (s.telegram_configured ? "configured (token never shown)" : "not configured");
    }).catch(function (e) { $("settingsError").textContent = e.message; });
  }
  $("saveSettingsBtn").addEventListener("click", function () {
    $("settingsError").textContent = "";
    var focus = {};
    document.querySelectorAll(".settings-focus-chk").forEach(function (c) { focus[c.getAttribute("data-sev")] = c.checked; });
    post("/api/settings", {
      severity_focus: focus,
      language: $("settingsLang").value,
      tactics_budget: parseInt($("settingsTactics").value, 10),
      gui_port: parseInt($("settingsGuiPort").value, 10),
      gui_theme: $("settingsGuiTheme").value,
      telegram_autodelete_seconds: parseInt($("settingsAutodelete").value, 10),
      lab_url: $("settingsLabUrl").value.trim(),
      rate_limit: $("settingsRateLimit").checked,
      allow_multisite_auto: $("settingsMultisiteAuto").checked,
    }).then(function (s) {
      $("settingsError").textContent = "Saved.";
      setTheme(s.gui_theme || "dark");
    }).catch(function (e) { $("settingsError").textContent = e.message; });
  });

  buildNav();
  showView("dashboard");
})();
