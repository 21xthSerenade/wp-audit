/* wp-audit GUI — vanilla JS, no framework, no external requests.
   Every view reads live data from the local /api/* endpoints.
   Presentation follows the WordPress Auditor concept mockup (dark/light
   themes, sidebar + bottom nav, cards, chips, terminal, modal, toast). */
(function () {
  "use strict";

  /* -- i18n (concept dictionary, plus nav_hunt / nav_lab / nav_corpus) -- */
  var i18n = {
    en: {
      nav_dashboard: "Dashboard",
      nav_audit: "Audit",
      nav_results: "Results",
      nav_ledger: "Ledger",
      nav_queue: "Queue",
      nav_hunt: "Hunt",
      nav_lab: "Lab",
      nav_corpus: "Corpus",
      nav_settings: "Settings",
      sub_general: "General",
      sub_lab: "Lab",
      sub_corpus: "Corpus",
      stat_audits: "Audits Run",
      stat_findings: "Findings by Severity",
      stat_parked: "Parked in Ledger",
      stat_parked_sub: "Manual retest on hunt",
      stat_credits: "Changelog Credits",
      quick_actions: "Quick Actions",
      act_new_audit: "+ New Audit",
      act_resume_queue: "Resume Queue",
      act_open_ledger: "Open Ledger",
      recent_audits: "Recent Audits",
      show_all: "Show All",
      show_less: "Show Less",
      audit_config: "Target Configuration",
      target_source: "Source Mode",
      slug_label: "Plugin / Theme Slug",
      lookup_btn: "Lookup",
      preset_label: "Scan Preset",
      start_audit: "Start Audit",
      jump_finish: "Finish Now",
      cancel_btn: "Cancel",
      live_execution: "Live Execution",
      expand_log: "Expand Log",
      collapse_log: "Collapse Log",
      open_results_btn: "Open in Results \u2192",
      audited_targets: "Audited Targets",
      filter_placeholder: "Filter by slug, severity or status\u2026",
      filter_no_match: "No targets match your filter.",
      parked_title: "Parked Findings",
      ledger_rule_note: "Design rule: Parked findings are re-tested manually by the operator during hunts. Automatic ledger retest is disabled.",
      round_report_btn: "Round Report (.md)",
      resume_queue_btn: "Resume Queue",
      pause_queue_btn: "Pause Queue",
      add_slug_title: "Add Target to Queue",
      queue_input_label: "Plugin Slug (with version dedupe check)",
      add_btn: "Add",
      queue_order_title: "Execution Order",
      nav_lab_full: "Lab Environment",
      lab_controls: "Lab Controls & Profiles",
      nav_corpus_full: "Corpus & Update-DB",
      sev_toggles_title: "Severity Toggles (All ON by default)",
      runtime_settings_title: "Runtime & Interface",
      copy_btn: "Copy",
      download_results_btn: "Download results (.zip)",
      download_finding_btn: "Download finding (.zip)"
    },
    id: {
      nav_dashboard: "Beranda",
      nav_audit: "Audit",
      nav_results: "Hasil",
      nav_ledger: "Ledger",
      nav_queue: "Antrean",
      nav_hunt: "Perburuan",
      nav_lab: "Lab",
      nav_corpus: "Korpus",
      nav_settings: "Pengaturan",
      sub_general: "Umum",
      sub_lab: "Lab",
      sub_corpus: "Korpus",
      stat_audits: "Audit Dijalankan",
      stat_findings: "Temuan per Tingkat Keparahan",
      stat_parked: "Diparkir di Ledger",
      stat_parked_sub: "Uji ulang manual saat perburuan",
      stat_credits: "Kredit Changelog",
      quick_actions: "Tindakan Cepat",
      act_new_audit: "+ Audit Baru",
      act_resume_queue: "Lanjutkan Antrean",
      act_open_ledger: "Buka Ledger",
      recent_audits: "Audit Terbaru",
      show_all: "Perluas Semua",
      show_less: "Ciutkan",
      audit_config: "Konfigurasi Target",
      target_source: "Mode Sumber",
      slug_label: "Slug Plugin / Tema",
      lookup_btn: "Periksa Versi",
      preset_label: "Preset Pemindaian",
      start_audit: "Mulai Audit",
      jump_finish: "Selesaikan Sekarang",
      cancel_btn: "Batalkan",
      live_execution: "Eksekusi Langsung",
      expand_log: "Perluas Log",
      collapse_log: "Ciutkan Log",
      open_results_btn: "Buka di Hasil \u2192",
      audited_targets: "Target yang Diaudit",
      filter_placeholder: "Filter berdasarkan slug, severity, atau status\u2026",
      filter_no_match: "Tidak ada target yang cocok dengan filter.",
      parked_title: "Temuan yang Diparkir",
      ledger_rule_note: "Aturan desain: Temuan yang diparkir diuji ulang secara manual oleh operator saat perburuan. Pengujian ulang otomatis dinonaktifkan.",
      round_report_btn: "Laporan Ronde (.md)",
      resume_queue_btn: "Lanjutkan Antrean",
      pause_queue_btn: "Jeda Antrean",
      add_slug_title: "Tambahkan Target ke Antrean",
      queue_input_label: "Slug Plugin (dengan pemeriksaan duplikasi versi)",
      add_btn: "Tambah",
      queue_order_title: "Urutan Eksekusi",
      nav_lab_full: "Lingkungan Lab",
      lab_controls: "Kontrol & Profil Lab",
      nav_corpus_full: "Korpus & Pembaruan Basis Data",
      sev_toggles_title: "Sakelar Tingkat Keparahan (Semua Aktif)",
      runtime_settings_title: "Runtime & Antarmuka",
      copy_btn: "Salin",
      download_results_btn: "Unduh hasil (.zip)",
      download_finding_btn: "Unduh temuan (.zip)"
    }
  };

  /* -- navigation (8 views; icons are feather-style inline SVG) -------- */
  var SECTIONS = [
    ["dashboard", "nav_dashboard", "Db", "1", '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/>'],
    ["audit", "nav_audit", "Au", "2", '<polygon points="5 3 19 12 5 21 5 3"/>'],
    ["results", "nav_results", "Re", "3", '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>'],
    ["ledger", "nav_ledger", "Le", "4", '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>'],
    ["hunt", "nav_hunt", "Hu", "5", '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>'],
    ["settings", "nav_settings", "Se", "6", '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>']
  ];
  /* NOTE: Lab and Corpus are NOT in SECTIONS on purpose - the nav
     holds 6 items only. Both views still exist and are reached
     from the Settings sub-tabs (Lab / Corpus), the dashboard lab
     chips, and showView("lab") / showView("corpus"). */
  var SEVERITIES = ["low", "medium", "high", "critical", "zero-day"];
  var SEV_TOGGLE_META = [
    ["zero-day", "Zero-Day", "Unpatched / novel vectors"],
    ["critical", "Critical", "CVSS 9.0 \u2013 10.0"],
    ["high", "High", "CVSS 7.0 \u2013 8.9"],
    ["medium", "Medium", "CVSS 4.0 \u2013 6.9"],
    ["low", "Low", "CVSS 0.1 \u2013 3.9"]
  ];
  var currentLang = "en";
  var currentTheme = "dark";
  var currentView = "dashboard";
  var currentJobId = null;
  var pollTimer = null;
  var preset = "full";
  var queuePreset = "full";
  var auditKind = "plugin";
  var sourceMode = "slug";
  var fileSlugEdited = false;
  var selectedCategory = "high";
  var shortlistPicks = [];
  var findingDocs = null;
  var currentFinding = null;
  var selectedTargetSlug = null;
  var selectedDocKey = "poc";
  var allTargets = [];
  var resultsFilterQuery = "";
  var lastDashboard = null;
  var lastCorpus = null;
  var lastLab = null;
  var lastLiveJobSlug = null;
  var lastUpdateDb = null;
  var shortlistPollTimer = null;
  var queuePollTimer = null;
  var queueLiveJobId = null;
  var queueLiveTimer = null;
  var queueLivePaused = false;
  var settingsPopupTimer = null;
  var auditsExpanded = false;
  var terminalExpanded = false;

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
  function t(key) { return (i18n[currentLang] && i18n[currentLang][key]) || i18n.en[key] || key; }

  /* -- toast / copy ----------------------------------------------------- */
  function showToast(msg) {
    var box = $("toastBox");
    box.textContent = msg;
    box.classList.add("show");
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(function () { box.classList.remove("show"); }, 2000);
  }
  function showSettingsPopup(ok, message) {
    var modal = $("settingsModal");
    $("settingsModalIcon").innerHTML = ok ? "&#10003;" : "&#10007;";
    $("settingsModalIcon").style.color = ok ? "#4ade80" : "var(--red)";
    $("settingsModalTitle").textContent = ok ? "Settings saved" : "Could not save settings";
    $("settingsModalMsg").textContent = message || "";
    modal.classList.add("open");
    if (settingsPopupTimer) clearTimeout(settingsPopupTimer);
    settingsPopupTimer = setTimeout(function () {
      modal.classList.remove("open");
    }, 2000);
  }
  $("settingsModalOk").addEventListener("click", function () {
    if (settingsPopupTimer) clearTimeout(settingsPopupTimer);
    $("settingsModal").classList.remove("open");
  });
  $("settingsModal").addEventListener("click", function (e) {
    if (e.target === $("settingsModal")) $("settingsModal").classList.remove("open");
  });
  function copyTextById(id) {
    var el = $(id);
    if (!el) return;
    var ta = document.createElement("textarea");
    ta.value = el.textContent;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (e) { /* clipboard unavailable */ }
    document.body.removeChild(ta);
    showToast(currentLang === "id" ? "Teks berhasil disalin" : "Copied to clipboard");
  }

  /* -- navigation ------------------------------------------------------- */
  function buildNav() {
    var desk = $("desktopNav");
    var mob = $("mobileNav");
    desk.innerHTML = "";
    mob.innerHTML = "";
    SECTIONS.forEach(function (s) {
      var label = t(s[1]);
      var active = currentView === s[0] ? " active" : "";
      var dBtn = document.createElement("button");
      dBtn.className = "nav-btn" + active;
      dBtn.type = "button";
      dBtn.setAttribute("data-nav", s[0]);
      dBtn.innerHTML = '<span class="nav-left"><svg viewBox="0 0 24 24">' + s[4] + '</svg><span>' + esc(label) + '</span></span><span class="kbd-hint">' + s[3] + "</span>";
      dBtn.addEventListener("click", function () { showView(s[0]); });
      desk.appendChild(dBtn);
      var mBtn = document.createElement("button");
      mBtn.className = "nav-btn" + active;
      mBtn.type = "button";
      mBtn.setAttribute("data-nav", s[0]);
      mBtn.innerHTML = '<svg viewBox="0 0 24 24">' + s[4] + '</svg><span class="nav-text">' + esc(label) + "</span>";
      mBtn.addEventListener("click", function () { showView(s[0]); });
      mob.appendChild(mBtn);
    });
    document.querySelectorAll("[data-nav]").forEach(function (el) {
      if (!el.classList.contains("nav-btn")) {
        el.addEventListener("click", function () { showView(el.getAttribute("data-nav")); });
      }
    });
  }
  function resetScrollToTop() {
    var main = $("mainScroll");
    if (main) main.scrollTop = 0;
    window.scrollTo(0, 0);
  }
  function showView(name) {
    currentView = name;
    document.querySelectorAll(".view-section").forEach(function (v) { v.classList.remove("active"); });
    var view = $("view-" + name);
    if (view) view.classList.add("active");
    document.querySelectorAll(".nav-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-nav") === name);
    });
    resetScrollToTop();
    if (name === "dashboard") loadDashboard();
    if (name === "audit") checkQueueLive();
    if (name === "results") loadResults();
    if (name === "ledger") loadLedger();
    if (name === "hunt") { loadHuntCategories(); loadQueue(); }
    if (name === "lab") loadLab();
    if (name === "corpus") loadCorpus();
    if (name === "settings") loadSettings();
  }
  function switchSettingsSub(sub) {
    if (sub === "lab") { showView("lab"); return; }
    if (sub === "corpus") { showView("corpus"); return; }
    ["general", "lab", "corpus"].forEach(function (s) {
      var btn = $("subTab" + s.charAt(0).toUpperCase() + s.slice(1));
      var sec = $("subview-" + s);
      if (btn) btn.classList.toggle("active", s === sub);
      if (sec) sec.classList.toggle("active", s === sub);
    });
    resetScrollToTop();
  }

  /* -- theme + language (concept toggles) ------------------------------- */
  function setTheme(theme) {
    currentTheme = theme;
    document.documentElement.setAttribute("data-theme", theme);
    var label = theme === "dark" ? "Dark" : "Light";
    if ($("mobThemeBtn")) $("mobThemeBtn").textContent = label;
    if ($("deskThemeBtn")) $("deskThemeBtn").textContent = "Theme: " + label;
    if ($("settingsGuiTheme")) $("settingsGuiTheme").value = theme;
    try { localStorage.setItem("wp-audit-theme", theme); } catch (e) { /* private mode */ }
  }
  function toggleTheme() {
    setTheme(currentTheme === "dark" ? "light" : "dark");
  }
  function applyTranslations() {
    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      var key = el.getAttribute("data-i18n");
      if (i18n[currentLang][key]) el.textContent = i18n[currentLang][key];
    });
    if ($("mobLangBtn")) $("mobLangBtn").textContent = currentLang.toUpperCase();
    if ($("deskLangBtn")) $("deskLangBtn").textContent = "Lang: " + currentLang.toUpperCase();
    if ($("settingsLang")) $("settingsLang").value = currentLang;
    var fi = $("resultsFilterInput");
    if (fi) fi.placeholder = t("filter_placeholder");
    buildNav();
    if (lastDashboard) renderDashboard(lastDashboard);
    renderTargets();
  }
  function setLanguage(lang) {
    currentLang = (lang === "id") ? "id" : "en";
    applyTranslations();
  }
  function toggleLang() {
    setLanguage(currentLang === "en" ? "id" : "en");
  }
  if ($("mobThemeBtn")) $("mobThemeBtn").addEventListener("click", toggleTheme);
  if ($("deskThemeBtn")) $("deskThemeBtn").addEventListener("click", toggleTheme);
  if ($("mobLangBtn")) $("mobLangBtn").addEventListener("click", toggleLang);
  if ($("deskLangBtn")) $("deskLangBtn").addEventListener("click", toggleLang);
  if ($("subTabGeneral")) $("subTabGeneral").addEventListener("click", function () { switchSettingsSub("general"); });
  if ($("subTabLab")) $("subTabLab").addEventListener("click", function () { switchSettingsSub("lab"); });
  if ($("subTabCorpus")) $("subTabCorpus").addEventListener("click", function () { switchSettingsSub("corpus"); });
  try {
    var savedTheme = localStorage.getItem("wp-audit-theme");
    if (savedTheme === "light" || savedTheme === "dark") setTheme(savedTheme);
  } catch (e) { /* ignore */ }

  /* -- shared bits ------------------------------------------------------ */
  function chip(text, cls) { return '<span class="chip ' + (cls || "chip-neutral") + '">' + esc(text) + "</span>"; }
  function sevChip(sev) {
    var map = { "low": "chip-green", "medium": "chip-blue", "high": "chip-amber", "critical": "chip-red", "zero-day": "chip-purple", "unknown": "chip-neutral" };
    return chip(sev, map[sev] || "chip-neutral");
  }
  function verdictChip(v) {
    v = String(v || "?").toUpperCase();
    if (v.indexOf("NO-FINDING") >= 0 || v === "CLEAN") return chip(v, "chip-green");
    if (v.indexOf("PARK") >= 0) return chip(v, "chip-amber");
    if (v.indexOf("SUBMIT") >= 0) return chip(v, "chip-red");
    return chip(v, "chip-neutral");
  }
  function row(k, v) { return '<div class="row" style="justify-content:space-between"><span>' + esc(k) + "</span><span>" + v + "</span></div>"; }

  /* -- dashboard -------------------------------------------------------- */
  function statCard(label, value, sub) {
    return '<div class="stat-card"><div class="stat-label">' + esc(label) + '</div><div class="stat-val">' + esc(value) + "</div>" + (sub ? '<div class="stat-sub">' + sub + "</div>" : "") + "</div>";
  }
  function getDefaultAuditLimit() {
    return window.innerWidth >= 1024 ? 5 : 4;
  }
  function renderDashboard(d) {
    var b = d.scoreboard || {};
    var bySev = b.findings_by_severity || {};
    var pills = '<div class="sev-pills-row">' +
      '<span class="sev-pill sev-zd">ZD ' + (bySev["zero-day"] || 0) + "</span>" +
      '<span class="sev-pill sev-c">C ' + (bySev.critical || 0) + "</span>" +
      '<span class="sev-pill sev-h">H ' + (bySev.high || 0) + "</span>" +
      '<span class="sev-pill sev-m">M ' + (bySev.medium || 0) + "</span>" +
      '<span class="sev-pill sev-l">L ' + (bySev.low || 0) + "</span>" +
      (bySev.unknown ? '<span class="sev-pill sev-unknown" title="Findings without a recorded severity">UNK ' + bySev.unknown + "</span>" : "") + "</div>";
    $("scoreCards").innerHTML =
      statCard(t("stat_audits"), b.audits_total || 0, (b.audits_clean || 0) + " clean \u00b7 " + (b.audits_with_findings || 0) + " with findings") +
      '<div class="stat-card"><div class="stat-label">' + esc(t("stat_findings")) + '</div><div class="stat-val">' + esc(b.findings_total || 0) + "</div>" + pills + "</div>" +
      statCard(t("stat_parked"), b.ledger_total || 0, t("stat_parked_sub")) +
      statCard(t("stat_credits"), b.credits_total || 0, "Patchstack / WP.org");
    $("scoreMeta").textContent = "Clean: " + (b.audits_clean || 0) + " \u00b7 with findings: " + (b.audits_with_findings || 0) +
      " \u00b7 hit rate: " + Math.round(b.hit_rate || 0) + "% \u00b7 streak: " + (b.streak || 0) + " days \u00b7 score: " + (b.audit_score || 0);
    renderRecentAudits(d.recent_audits || []);
    var lab = d.lab || {};
    var chipEl = $("dashLabChip");
    var port = "";
    try { port = (lab.lab_url || "").split(":").pop() || "8080"; } catch (e) { port = "8080"; }
    if (lab.up) {
      chipEl.className = "chip chip-green chip-clickable";
      $("dashLabStatusText").textContent = "LAB READY (:" + port + ")";
    } else {
      chipEl.className = "chip chip-red chip-clickable";
      $("dashLabStatusText").textContent = "LAB DOWN";
    }
    var brand = "127.0.0.1:" + (window.location.port || "8765") + " \u00b7 v" + (d.version || "");
    if ($("mobBrandSub")) $("mobBrandSub").textContent = brand;
    if ($("deskBrandSub")) $("deskBrandSub").textContent = brand;
    api("/api/lab").then(function (lb) {
      var info = lb.info || {};
      var st = lb.status || {};
      $("dashLabMeta").textContent = "WordPress " + (info.wp_version || "?") + " \u00b7 PHP " + (info.php_version || "?") +
        " \u00b7 MariaDB " + (st.mariadb ? "running" : "down");
    }).catch(function () { /* keep the default meta text */ });
    api("/api/lab/doctor").then(function (dd) {
      var s = dd.summary || {};
      var el = $("dashDoctorChip");
      if ((s.fail || 0) > 0) { el.className = "chip chip-red chip-clickable"; el.textContent = "Doctor: " + s.fail + " FAIL"; }
      else if ((s.warn || 0) > 0) { el.className = "chip chip-amber chip-clickable"; el.textContent = "Doctor: " + s.warn + " WARN"; }
      else { el.className = "chip chip-green chip-clickable"; el.textContent = "Doctor: OK"; }
    }).catch(function () { /* keep the placeholder */ });
  }
  function renderRecentAudits(recent) {
    var list = $("recentAuditsList");
    var btn = $("expandAuditsBtn");
    var limit = auditsExpanded ? recent.length : getDefaultAuditLimit();
    var visible = recent.slice(0, limit);
    list.innerHTML = visible.length ? visible.map(function (a) {
      return '<div class="audit-row" data-slug="' + esc(a.slug) + '"><div><div class="slug-mono">' + esc(a.slug) + ' <span style="color:var(--text-dim);font-weight:400;">' + esc(a.version || "") + '</span></div>' +
        '<div class="meta-sub">' + (a.findings || 0) + " findings</div></div>" + verdictChip(a.verdict) + "</div>";
    }).join("") : '<p class="muted">No audits yet — run one from the Audit screen.</p>';
    btn.textContent = auditsExpanded ? t("show_less") : t("show_all") + " (" + recent.length + ")";
    document.querySelectorAll("#recentAuditsList .audit-row").forEach(function (el) {
      el.addEventListener("click", function () { openTargetInResults(el.getAttribute("data-slug")); });
    });
  }
  function loadDashboard() {
    api("/api/dashboard").then(function (d) {
      lastDashboard = d;
      renderDashboard(d);
    }).catch(function (e) { $("recentAuditsList").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  $("expandAuditsBtn").addEventListener("click", function () {
    auditsExpanded = !auditsExpanded;
    if (lastDashboard) renderRecentAudits(lastDashboard.recent_audits || []);
  });
  $("dashLabChip").addEventListener("click", function () { showView("lab"); });
  $("dashDoctorChip").addEventListener("click", function () { showView("lab"); });

  /* -- shared live-execution rendering ---------------------------------- */
  function fmtEta(seconds) {
    if (seconds == null) return "\u2014";
    var s = Math.max(0, Math.round(seconds));
    if (s < 60) return s + "s";
    return Math.floor(s / 60) + ":" + ("0" + (s % 60)).slice(-2);
  }
  function renderProbesEta(job) {
    var run = job.probes_run, planned = job.probes_planned;
    $("probeCounterText").textContent = "Probes: " + (run == null
      ? (planned == null ? "\u2014" : "0 / " + planned)
      : run + " / " + (planned == null ? "?" : planned));
    $("etaCounterText").textContent = "ETA: " + fmtEta(job.eta_seconds);
  }
  /* Stage chips: a stage listed in job.skipped_stages renders muted
     ("skipped"); once the job reaches a terminal status no chip stays
     "active" — finished stages are done, the rest stay idle. */
  function renderStageChips(job) {
    var stage = job.stage || 0;
    var skipped = job.skipped_stages || [];
    var terminal = job.status === "done" || job.status === "failed" ||
      job.status === "cancelled" || job.status === "stopped";
    for (var i = 1; i <= 4; i++) {
      var el = $("stg-" + i);
      var cls = "stage-box";
      if (skipped.indexOf(i) >= 0) cls += " skipped";
      else if (terminal) cls += (i <= stage ? " done" : "");
      else if (i < stage) cls += " done";
      else if (i === stage) cls += " active";
      el.className = cls;
    }
  }
  function showVerdictCard(job, resultsSlug) {
    var card = $("auditVerdictCard");
    card.style.display = "block";
    card.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;"><div>' +
      '<div style="font-family:var(--mono);font-weight:800;font-size:13px;color:var(--red);">JOB ' + esc(String(job.status).toUpperCase()) + (job.verdict ? " \u00b7 VERDICT: " + esc(String(job.verdict).toUpperCase()) : "") + "</div>" +
      (job.error ? '<div class="meta-sub" style="color:var(--text);">' + esc(job.error) + "</div>" : "") + "</div>" +
      (resultsSlug ? '<button class="btn btn-primary btn-sm" id="openResultsBtn" type="button">' + esc(t("open_results_btn")) + "</button>" : "") + "</div>";
    var openBtn = $("openResultsBtn");
    if (openBtn) openBtn.addEventListener("click", function () { openTargetInResults(resultsSlug); });
  }

  /* -- audit runner ----------------------------------------------------- */
  function setSourceMode(mode) {
    sourceMode = mode;
    ["slug", "zip", "url"].forEach(function (m) {
      var btn = $("src" + m.charAt(0).toUpperCase() + m.slice(1) + "Btn");
      if (btn) btn.classList.toggle("active", m === mode);
    });
    var input = $("auditSlugInput");
    var lookup = $("lookupBtn");
    var info = $("versionLookupInfo");
    var group = $("fileSlugGroup");
    if (mode === "slug") {
      $("targetInputLabel").textContent = t("slug_label");
      input.placeholder = "e.g. contact-form-7";
      lookup.style.display = "inline-flex";
      info.textContent = "";
      group.style.display = "none";
    } else if (mode === "zip") {
      $("targetInputLabel").textContent = "Local ZIP path";
      input.placeholder = "/path/to/plugin.zip";
      lookup.style.display = "none";
      info.textContent = "Local archive mode: the file must exist on this machine.";
      group.style.display = "flex";
      deriveFileSlug();
    } else {
      $("targetInputLabel").textContent = "Direct package URL";
      input.placeholder = "https://example.com/plugin.zip";
      lookup.style.display = "none";
      info.textContent = "Direct URL package fetch enabled.";
      group.style.display = "flex";
      deriveFileSlug();
    }
  }
  function deriveFileSlug() {
    if (fileSlugEdited) return;
    var val = $("auditSlugInput").value.trim();
    var base = val.split("/").pop().split("?")[0].replace(/\.zip$/i, "");
    base = base.replace(/-\d+(?:\.\d+)*(?:[-.].*)?$/, "").toLowerCase();
    base = base.replace(/[^a-z0-9\-]/g, "");
    $("fileSlugInput").value = base;
  }
  ["srcSlugBtn", "srcZipBtn", "srcUrlBtn"].forEach(function (id) {
    $(id).addEventListener("click", function () {
      setSourceMode(id === "srcSlugBtn" ? "slug" : id === "srcZipBtn" ? "zip" : "url");
    });
  });
  $("auditSlugInput").addEventListener("input", function () {
    if (sourceMode !== "slug") deriveFileSlug();
  });
  $("fileSlugInput").addEventListener("input", function () { fileSlugEdited = true; });
  $("kindPluginBtn").addEventListener("click", function () {
    auditKind = "plugin";
    $("kindPluginBtn").classList.add("active");
    $("kindThemeBtn").classList.remove("active");
  });
  $("kindThemeBtn").addEventListener("click", function () {
    auditKind = "theme";
    $("kindThemeBtn").classList.add("active");
    $("kindPluginBtn").classList.remove("active");
  });
  document.querySelectorAll(".preset-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      preset = btn.getAttribute("data-preset");
      document.querySelectorAll(".preset-btn").forEach(function (b) { b.classList.toggle("active", b === btn); });
    });
  });
  document.querySelectorAll(".queue-preset-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      queuePreset = btn.getAttribute("data-preset");
      document.querySelectorAll(".queue-preset-btn").forEach(function (b) { b.classList.toggle("active", b === btn); });
    });
  });
  $("lookupBtn").addEventListener("click", function () {
    var slug = $("auditSlugInput").value.trim().toLowerCase();
    if (!slug) { $("versionLookupInfo").textContent = "Type a slug first."; return; }
    $("versionLookupInfo").textContent = "Looking up\u2026";
    api("/api/lookup?slug=" + encodeURIComponent(slug) + "&kind=" + encodeURIComponent(auditKind))
      .then(function (m) {
        $("versionLookupInfo").innerHTML = "Latest: <span class='mono'>" + esc(m.version || "?") + "</span> \u00b7 " +
          esc(m.active_installs || "?") + " installs \u00b7 profiles: " + (m.profiles || []).map(function (p) { return '<span class="chip chip-neutral">' + esc(p) + "</span>"; }).join("");
      })
      .catch(function (e) { $("versionLookupInfo").textContent = "Lookup failed: " + e.message; });
  });
  $("expandTermBtn").addEventListener("click", function () {
    terminalExpanded = !terminalExpanded;
    $("auditTerminal").classList.toggle("expanded", terminalExpanded);
    $("expandTermBtn").textContent = terminalExpanded ? t("collapse_log") : t("expand_log");
  });
  $("startAuditBtn").addEventListener("click", function () {
    $("auditError").textContent = "";
    var payload = {
      kind: auditKind,
      preset: preset,
      lab_url: $("labUrlInput").value.trim(),
      dry_run: $("dryRunChk").checked,
      static_only: $("staticOnlyChk").checked,
      allow_destructive: $("destructiveChk").checked
    };
    if (sourceMode === "slug") {
      payload.slug = $("auditSlugInput").value.trim().toLowerCase();
    } else if (sourceMode === "zip") {
      payload.slug = $("fileSlugInput").value.trim().toLowerCase();
      payload.zip = $("auditSlugInput").value.trim();
    } else {
      payload.slug = $("fileSlugInput").value.trim().toLowerCase();
      payload.url = $("auditSlugInput").value.trim();
    }
    if (!payload.slug) { $("auditError").textContent = "Type a plugin slug first."; return; }
    post("/api/jobs", payload).then(function (job) {
      currentJobId = job.id;
      $("cancelAuditBtn").disabled = false;
      $("startAuditBtn").disabled = true;
      $("auditTerminal").textContent = "";
      $("auditVerdictCard").style.display = "none";
      $("auditVerdictCard").innerHTML = "";
      for (var i = 1; i <= 4; i++) $("stg-" + i).className = "stage-box";
      $("auditProgressFill").style.width = "0%";
      $("probeCounterText").textContent = "Probes: \u2014";
      $("etaCounterText").textContent = "ETA: \u2014";
      $("jobStatus").textContent = "running";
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
  /* Terminal logs follow new output only while the user is already
     at the bottom; when they scrolled up to read earlier lines the
     poll must not yank them back down to the bottom. */
  function setTerminalLog(el, lines) {
    var atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    el.textContent = (lines || []).join("\n");
    if (atBottom) el.scrollTop = el.scrollHeight;
  }
  function pollJob() {
    if (!currentJobId) return;
    api("/api/jobs/" + currentJobId + "?tail=200").then(function (job) {
      if (job.slug) lastLiveJobSlug = job.slug;
      if (job.current_slug) lastLiveJobSlug = job.current_slug;
      $("jobStatus").textContent = job.status;
      renderProbesEta(job);
      renderStageChips(job);
      var planned = job.probes_planned || 0, run = job.probes_run || 0;
      $("auditProgressFill").style.width = planned ? Math.min(100, Math.round(run / planned * 100)) + "%" : (job.status === "done" ? "100%" : "0%");
      setTerminalLog($("auditTerminal"), job.log);
      if (job.status === "done" || job.status === "failed" || job.status === "cancelled") {
        clearInterval(pollTimer); pollTimer = null;
        $("cancelAuditBtn").disabled = true;
        $("startAuditBtn").disabled = false;
        showVerdictCard(job, job.slug || job.current_slug);
      }
    }).catch(function (e) { $("jobStatus").textContent = "poll error: " + e.message; });
  }

  /* -- queue live execution in the Audit view (B7) ------------------- */
  function setQueuePauseBtn(paused) {
    var btn = $("queuePauseBtn");
    queueLivePaused = paused;
    if (paused) {
      btn.textContent = "Start";
      btn.className = "btn btn-sm btn-ok";
    } else {
      btn.textContent = "Pause";
      btn.className = "btn btn-sm btn-warn";
    }
  }
  function enterQueueLiveMode(jobId, paused) {
    if (queueLiveJobId === jobId && queueLiveTimer) { setQueuePauseBtn(!!paused); return; }
    queueLiveJobId = jobId;
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    currentJobId = null;
    $("queueLiveControls").style.display = "flex";
    $("startAuditBtn").disabled = true;
    setQueuePauseBtn(!!paused);
    if (queueLiveTimer) clearInterval(queueLiveTimer);
    queueLiveTimer = setInterval(pollQueueJob, 1000);
    pollQueueJob();
  }
  function exitQueueLiveMode() {
    if (queueLiveTimer) { clearInterval(queueLiveTimer); queueLiveTimer = null; }
    queueLiveJobId = null;
    $("queueLiveControls").style.display = "none";
    $("startAuditBtn").disabled = false;
    $("jobStatus").textContent = "idle";
  }
  function pollQueueJob() {
    if (!queueLiveJobId) return;
    api("/api/jobs/" + queueLiveJobId + "?tail=200").then(function (job) {
      if (job.current_slug) lastLiveJobSlug = job.current_slug;
      if (job.slug) lastLiveJobSlug = job.slug;
      setQueuePauseBtn(job.status === "paused");
      $("queueLiveMeta").textContent = "Queue run \u00b7 " + (job.current_slug ? "auditing " + job.current_slug : job.status) + " \u00b7 " + job.status;
      $("jobStatus").textContent = job.status;
      renderProbesEta(job);
      renderStageChips(job);
      setTerminalLog($("auditTerminal"), job.log);
      if (job.status === "done" || job.status === "failed" || job.status === "stopped" || job.status === "cancelled") {
        exitQueueLiveMode();
        $("jobStatus").textContent = job.status;
        showVerdictCard(job, job.current_slug || job.slug);
      }
    }).catch(function (e) { $("jobStatus").textContent = "poll error: " + e.message; });
  }
  function checkQueueLive() {
    if (currentView !== "audit") return;
    api("/api/queue").then(function (q) {
      var run = q.run || null;
      if (run && (run.status === "running" || run.status === "paused")) {
        enterQueueLiveMode(run.job_id, run.status === "paused");
      } else if (queueLiveJobId) {
        pollQueueJob();
      }
    }).catch(function () { /* keep the normal form */ });
  }
  $("queuePauseBtn").addEventListener("click", function () {
    if (!queueLiveJobId) return;
    var action = queueLivePaused ? "resume" : "pause";
    post("/api/queue/run/" + action, { job_id: queueLiveJobId }).then(function (job) {
      setQueuePauseBtn(job.status === "paused");
    }).catch(function (e) { alert(e.message); });
  });
  $("queueStopBtn").addEventListener("click", function () {
    if (!queueLiveJobId) return;
    post("/api/queue/run/stop", { job_id: queueLiveJobId }).then(function () {
      exitQueueLiveMode();
    }).catch(function (e) { alert(e.message); });
  });
  setInterval(function () {
    if (currentView === "audit" && !queueLiveJobId) checkQueueLive();
  }, 2000);

  /* -- results ---------------------------------------------------------- */
  function applyResultsFilter(value) {
    resultsFilterQuery = (value || "").trim().toLowerCase();
    renderTargets();
  }
  window.applyResultsFilter = applyResultsFilter;
  function loadResults() {
    api("/api/results").then(function (d) {
      allTargets = d.targets || [];
      renderTargets();
    }).catch(function (e) { $("resultsTargetList").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function downloadLink(url, label) {
    return '<a class="btn btn-sm" href="' + esc(url) + '" download ' +
      'style="text-decoration:none;display:inline-flex;align-items:center;">' +
      esc(label) + "</a>";
  }
  function renderTargets() {
    var q = resultsFilterQuery;
    var list = allTargets.filter(function (tgt) {
      if (!q) return true;
      var hay = (tgt.slug + " " + Object.keys(tgt.by_severity || {}).join(" ") + " " + (tgt.total ? "finding" : "no finding")).toLowerCase();
      return hay.indexOf(q) >= 0;
    });
    var countEl = $("resultsCount");
    if (countEl) {
      countEl.textContent = list.length === allTargets.length
        ? (currentLang === "id" ? allTargets.length + " target" : allTargets.length + " target" + (allTargets.length === 1 ? "" : "s"))
        : (currentLang === "id" ? list.length + " dari " + allTargets.length + " target" : list.length + " of " + allTargets.length + " targets");
    }
    var emptyEl = $("resultsEmptyState");
    if (emptyEl) {
      /* The "no match" text only applies when a filter is active;
         with no query the list itself shows the "no results yet"
         note, so the banner stays hidden. */
      emptyEl.style.display = (list.length === 0 && q) ? "block" : "none";
      emptyEl.textContent = t("filter_no_match");
    }
    $("resultsTargetList").innerHTML = list.length ? list.map(function (tgt) {
      var activeStyle = tgt.slug === selectedTargetSlug ? "border-color: var(--accent); background: var(--accent-soft);" : "";
      var sevKeys = Object.keys(tgt.by_severity || {});
      var meta = sevKeys.length ? sevKeys.map(function (s) { return s + ": " + (tgt.by_severity[s] || []).length; }).join(" \u00b7 ") : "0 findings";
      return '<div class="audit-row" style="' + activeStyle + '" data-slug="' + esc(tgt.slug) + '"><div><div class="slug-mono">' + esc(tgt.slug) + '</div><div class="meta-sub">' + esc(meta) + '</div></div>' +
        '<div style="display:flex;gap:8px;align-items:center;">' +
        (tgt.total ? downloadLink("/api/results/" + encodeURIComponent(tgt.slug) + "/download", t("download_results_btn")) : "") +
        (tgt.total ? chip("FINDING", "chip-red") : chip("NO FINDING", "chip-green")) + "</div></div>";
    }).join("") : '<p class="muted">' + (resultsFilterQuery ? esc(t("filter_no_match")) : "No results yet — results folders appear here after an audit with findings.") + "</p>";
    document.querySelectorAll("#resultsTargetList .audit-row").forEach(function (el) {
      el.addEventListener("click", function (ev) {
        if (ev.target.closest("a[download]")) return;
        openTarget(el.getAttribute("data-slug"));
      });
    });
  }
  function openTarget(slug) {
    if (!slug) {
      $("resultsDetailPane").innerHTML = '<p class="error-text">No target selected.</p>';
      return;
    }
    selectedTargetSlug = slug;
    selectedDocKey = "poc";
    renderTargets();
    api("/api/results/" + encodeURIComponent(slug)).then(function (tgt) {
      var groups = tgt.by_severity || {};
      var html = "";
      if (!Object.keys(groups).length) {
        html = '<p class="muted">No findings recorded for this target.</p>';
        api("/api/coverage/" + encodeURIComponent(slug)).then(function (c) {
          html += '<div class="md-viewer" id="activeMdContent">' + esc(c.statement) + '</div>' +
            '<div class="copy-row-separated"><button class="btn btn-sm" id="copyDetailBtn" type="button">' + esc(t("copy_btn")) + "</button></div>";
          $("resultsDetailPane").innerHTML = '<div class="card-header"><span class="card-title">STRICT-GATE DETAIL</span>' + chip("NO FINDING", "chip-green") + "</div>" +
            '<div class="slug-mono" style="font-size:15px;margin-bottom:4px;">' + esc(slug) + '</div><p class="meta-sub" style="margin-bottom:12px;">Coverage statement attached</p>' + html;
          bindCopyButton();
        }).catch(function () { $("resultsDetailPane").innerHTML = html; });
        api("/api/audits/" + encodeURIComponent(slug)).then(function (a) {
          $("resultsDetailPane").innerHTML += '<h3 style="margin-top:14px">Audit history</h3>' + (a.audits || []).map(function (row) {
            return '<div class="audit-row"><div><div class="slug-mono">' + esc(row.dir) + '</div><div class="meta-sub">' + esc(row.version) + "</div></div>" + verdictChip(row.verdict) + "</div>";
          }).join("");
        }).catch(function () { /* no audit history */ });
        return;
      }
      html = '<div class="card-header"><span class="card-title">STRICT-GATE DETAIL</span></div>' +
        '<div class="slug-mono" style="font-size:15px;margin-bottom:4px;">' + esc(slug) + "</div>" +
        '<div style="margin-bottom:12px;">' + downloadLink("/api/results/" + encodeURIComponent(slug) + "/download", t("download_results_btn")) + "</div>" +
        Object.keys(groups).map(function (sev) {
          return "<h3 style='margin-top:10px'>" + sevChip(sev) + "</h3>" + groups[sev].map(function (f) {
            return '<div class="audit-row" data-slug="' + esc(slug) + '" data-sev="' + esc(sev) + '" data-fid="' + esc(f.id) + '"><div><div class="slug-mono">' + esc(f.id) + '</div><div class="meta-sub">' +
              Object.keys(f.docs || {}).filter(function (k) { return f.docs[k]; }).join(", ") + '</div></div>' +
              '<div style="display:flex;gap:8px;align-items:center;">' +
              downloadLink("/api/results/" + encodeURIComponent(slug) + "/" + encodeURIComponent(sev) + "/" + encodeURIComponent(f.id) + "/download", t("download_finding_btn")) +
              "<span>\u203a</span></div></div>";
          }).join("");
        }).join("");
      $("resultsDetailPane").innerHTML = html;
      document.querySelectorAll("#resultsDetailPane .audit-row[data-fid]").forEach(function (el) {
        el.addEventListener("click", function (ev) {
          if (ev.target.closest("a[download]")) return;
          openFinding(el.getAttribute("data-slug"), el.getAttribute("data-sev"), el.getAttribute("data-fid"));
        });
      });
    }).catch(function (e) { $("resultsDetailPane").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  function bindCopyButton() {
    var b = $("copyDetailBtn");
    if (b) b.addEventListener("click", function () { copyTextById("activeMdContent"); });
  }
  function openFinding(slug, sev, fid) {
    api("/api/results/" + encodeURIComponent(slug) + "/" + encodeURIComponent(sev) + "/" + encodeURIComponent(fid)).then(function (f) {
      findingDocs = f.docs || {};
      currentFinding = { slug: slug, sev: sev, fid: fid };
      renderFindingDetail(f);
    }).catch(function (e) {
      $("resultsDetailPane").innerHTML = '<p class="error-text">Failed to load finding: ' + esc(e.message) + "</p>";
    });
  }
  function renderFindingDetail(f) {
    var slug = currentFinding.slug, sev = currentFinding.sev, fid = currentFinding.fid;
    var d = f.decision || {};
    var gate = (f.gate || []).map(function (g) {
      return '<div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);gap:8px;">' +
        '<span style="font-size:12px;font-weight:600;">' + esc(g.label || g.item || "?") + "</span>" +
        chip(String(g.result || "?").toUpperCase(), (g.result || "").toUpperCase() === "PASS" ? "chip-green" : "chip-amber") + "</div>";
    }).join("");
    var draft = f.draft_check;
    var draftHtml = draft ? '<div style="margin-top:8px"><strong>Patchstack draft validator:</strong> ' + (draft.valid ? chip("valid", "chip-green") : chip("missing: " + (draft.missing || []).join(", "), "chip-amber")) +
      (draft.issues || []).map(function (i) { return '<div class="meta-sub">' + esc(i.field) + ": " + esc(i.reason) + "</div>"; }).join("") + "</div>" : "";
    var tabs = [["poc", "PoC", "poc.md"], ["documentation", "Documentation", "documentation.md"], ["manual", "Manual test", "manual-test.md"], ["technique", "Technique", "technique.md"], ["patchstack", "Patchstack draft", "patchstack-draft.md"]];
    var docText = findingDocs[docFileFor(selectedDocKey)] || "(not present)";
    $("resultsDetailPane").innerHTML =
      '<div class="card-header"><span class="card-title">STRICT-GATE DETAIL</span>' + sevChip(sev) + "</div>" +
      '<div style="font-weight:700;font-size:15px;margin-bottom:4px;">' + esc(slug) + " \u00b7 " + esc(fid) + "</div>" +
      '<div class="meta-sub" style="margin-bottom:12px;">' + esc(f.cvss_vector || "") + " \u00b7 CVSS " + (f.cvss_score == null ? "?" : f.cvss_score) + " \u00b7 gate: " + esc(d.decision || "?") + "</div>" +
      (d.rationale ? '<p style="margin-bottom:12px">' + esc(d.rationale) + "</p>" : "") +
      '<div class="doc-tabs-grid">' + tabs.map(function (tb) {
        return '<button class="doc-tab-btn' + (selectedDocKey === tb[0] ? " active" : "") + '" type="button" data-doc="' + tb[0] + '">' + tb[1] + "</button>";
      }).join("") + "</div>" +
      '<div class="copy-row-separated" style="display:flex;gap:8px;">' +
      downloadLink("/api/results/" + encodeURIComponent(slug) + "/" + encodeURIComponent(sev) + "/" + encodeURIComponent(fid) + "/download", t("download_finding_btn")) +
      downloadLink("/api/results/" + encodeURIComponent(slug) + "/download", t("download_results_btn")) +
      '<button class="btn btn-sm" id="copyDetailBtn" type="button">' + esc(t("copy_btn")) + "</button></div>" +
      '<div class="md-viewer" id="activeMdContent">' + esc(docText) + "</div>" +
      '<div style="margin-top:16px;"><div class="card-title" style="margin-bottom:8px;">Patchstack Draft Validator</div>' +
      '<div style="padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg-input);">' + (gate || '<div class="meta-sub">No gate checks recorded.</div>') + draftHtml + "</div></div>";
    document.querySelectorAll("#resultsDetailPane .doc-tab-btn").forEach(function (b) {
      b.addEventListener("click", function () { selectDocTab(b.getAttribute("data-doc")); });
    });
    bindCopyButton();
  }
  function docFileFor(key) {
    return { poc: "poc.md", documentation: "documentation.md", manual: "manual-test.md", technique: "technique.md", patchstack: "patchstack-draft.md" }[key] || "poc.md";
  }
  function selectDocTab(key) {
    selectedDocKey = key;
    if (!currentFinding) return;
    api("/api/results/" + encodeURIComponent(currentFinding.slug) + "/" + encodeURIComponent(currentFinding.sev) + "/" + encodeURIComponent(currentFinding.fid)).then(function (f) {
      findingDocs = f.docs || {};
      renderFindingDetail(f);
    }).catch(function () { /* keep the current pane */ });
  }
  function openTargetInResults(slug, fallbackSlug) {
    /* Queue-run jobs carry the target in current_slug, not slug, so
       a bare job.slug is empty here — fall back to the slug the live
       job is actually auditing (passed in, or the last one seen). */
    var target = slug || fallbackSlug || lastLiveJobSlug;
    selectedTargetSlug = target || null;
    selectedDocKey = "poc";
    showView("results");
    if (!target) {
      $("resultsDetailPane").innerHTML = '<p class="error-text">No target to open — no audit is running.</p>';
      return;
    }
    openTarget(target);
  }

  /* -- ledger ----------------------------------------------------------- */
  function loadLedger() {
    api("/api/ledger").then(function (d) {
      var entries = d.entries || [];
      $("ledgerCountChip").textContent = entries.length + " Parked Findings";
      $("ledgerCountChip").className = "chip " + (entries.length ? "chip-amber" : "chip-neutral");
      $("ledgerPath").textContent = "Ledger: " + (d.path || "(not found)") + (d.note ? " \u2014 " + d.note : "");
      $("ledgerTableBody").innerHTML = entries.length ? entries.map(function (e) {
        return '<tr data-id="' + e.id + '"><td class="mono">' + e.id + '</td><td>' + esc(e.title) + '</td><td>' + sevChipFromText(e.severity) + '</td><td>' + chip(e.status, e.status === "PARKED" ? "chip-amber" : "chip-neutral") + "</td></tr>";
      }).join("") : '<tr><td colspan="4" class="muted">Ledger is empty.</td></tr>';
      document.querySelectorAll("#ledgerTableBody tr[data-id]").forEach(function (tr) {
        tr.addEventListener("click", function () {
          api("/api/ledger/" + tr.getAttribute("data-id")).then(function (e) {
            $("ledgerEntry").hidden = false;
            $("ledgerEntry").textContent = e.text || "";
          }).catch(function (err) { $("ledgerEntry").hidden = false; $("ledgerEntry").textContent = err.message; });
        });
      });
    }).catch(function (e) { $("ledgerTableBody").innerHTML = '<tr><td colspan="4" class="error-text">' + esc(e.message) + "</td></tr>"; });
  }
  function sevChipFromText(sevText) {
    var s = String(sevText || "").toLowerCase();
    var sev = "unknown";
    if (s.indexOf("critical") >= 0 || s.indexOf("9.") >= 0 || s.indexOf("10") >= 0) sev = "critical";
    else if (s.indexOf("high") >= 0 || s.indexOf("7.") >= 0 || s.indexOf("8.") >= 0) sev = "high";
    else if (s.indexOf("medium") >= 0 || s.indexOf("4.") >= 0 || s.indexOf("5.") >= 0 || s.indexOf("6.") >= 0) sev = "medium";
    else if (s.indexOf("low") >= 0 || s.indexOf("0.") >= 0 || s.indexOf("1.") >= 0 || s.indexOf("2.") >= 0 || s.indexOf("3.") >= 0) sev = "low";
    else if (s.indexOf("zero") >= 0) sev = "zero-day";
    return chip(sevText || "?", sev === "unknown" ? "chip-neutral" : (sev === "low" ? "chip-green" : sev === "medium" ? "chip-blue" : sev === "high" ? "chip-amber" : sev === "critical" ? "chip-red" : "chip-purple"));
  }

  /* -- hunt / queue ------------------------------------------------------ */
  function loadHuntCategories() {
    api("/api/hunt/categories").then(function (d) {
      $("categoryRow").innerHTML = (d.categories || []).map(function (c) {
        return '<button class="seg-btn cat-btn" type="button" data-cat="' + c.key + '">' + esc(c.label) + "</button>";
      }).join("");
      document.querySelectorAll(".cat-btn").forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-cat") === selectedCategory);
        b.addEventListener("click", function () {
          selectedCategory = b.getAttribute("data-cat");
          document.querySelectorAll(".cat-btn").forEach(function (x) { x.classList.toggle("active", x === b); });
        });
      });
      /* No severity toggles here on purpose: the Hunt shortlist
         uses the severity focus from Settings (the server defaults
         focus from settings when the request omits it). */
    }).catch(function (e) { $("shortlistError").textContent = e.message; });
  }
  function renderShortlistTable(r) {
    shortlistPicks = r.picks || [];
    $("shortlistMeta").textContent = "File: " + (r.file || "") + " \u00b7 evaluated: " + (r.evaluated || 0) + " \u00b7 pages: " + (r.pages_scanned || 0) + " \u00b7 skipped by dedupe: " + ((r.flags || {}).dedupe_skipped || 0);
    $("shortlistTable").innerHTML = shortlistPicks.length ? '<table><thead><tr><th></th><th>Slug</th><th>Installs</th><th>Type</th><th>Severity</th><th>Profile</th><th>Updated</th><th>Patched</th></tr></thead><tbody>' +
      shortlistPicks.map(function (p, i) {
        return '<tr><td><input type="checkbox" class="pick-chk" data-i="' + i + '" checked /></td><td class="slug-mono">' + esc(p.slug) + '</td><td class="mono">' + esc(p.installs) + '</td><td>' + esc(p.type || "") + '</td><td class="mono">' + esc(p.max_cve_cvss == null ? "\u2014" : p.max_cve_cvss) + '</td><td>' +
          (p.profiles || []).map(function (pr) { return '<span class="chip chip-neutral">' + esc(pr) + "</span>"; }).join("") + '</td><td class="mono">' + esc(p.last_updated || "") + '</td><td class="mono">' + esc(p.patched == null ? "\u2014" : p.patched) + "</td></tr>";
      }).join("") + "</tbody></table>" : '<p class="muted">No picks \u2014 the pool is exhausted or every candidate was skipped by dedupe.</p>';
    $("addToQueueBtn").disabled = !shortlistPicks.length;
  }
  function pollShortlistJob(jobId) {
    api("/api/jobs/" + jobId + "?tail=200").then(function (job) {
      setTerminalLog($("shortlistTerm"), (job.log || []).length ? job.log : ["[shortlist] running\u2026"]);
      if (job.status === "done") {
        if (shortlistPollTimer) { clearInterval(shortlistPollTimer); shortlistPollTimer = null; }
        $("buildShortlistBtn").disabled = false;
        renderShortlistTable(job.result || {});
      } else if (job.status === "failed" || job.status === "cancelled") {
        if (shortlistPollTimer) { clearInterval(shortlistPollTimer); shortlistPollTimer = null; }
        $("buildShortlistBtn").disabled = false;
        $("shortlistError").textContent = job.error || ("Shortlist job " + job.status);
      }
    }).catch(function (e) {
      if (shortlistPollTimer) { clearInterval(shortlistPollTimer); shortlistPollTimer = null; }
      $("buildShortlistBtn").disabled = false;
      $("shortlistError").textContent = e.message;
    });
  }
  $("buildShortlistBtn").addEventListener("click", function () {
    $("shortlistError").textContent = "";
    $("shortlistTable").innerHTML = "<p class='muted'>Generating shortlist \u2014 this runs the real hunt engine (wordpress.org lookups)\u2026</p>";
    $("shortlistTerm").textContent = "[shortlist] starting\u2026";
    $("buildShortlistBtn").disabled = true;
    /* No focus field: the server defaults the severity focus from
       Settings when the request omits it. */
    post("/api/hunt/shortlist", {
      category: selectedCategory,
      count: parseInt($("shortlistCount").value, 10),
      kind: $("shortlistKind").value,
      cold_only: $("coldOnlyChk").checked
    }).then(function (job) {
      if (shortlistPollTimer) clearInterval(shortlistPollTimer);
      shortlistPollTimer = setInterval(function () { pollShortlistJob(job.id); }, 1000);
      pollShortlistJob(job.id);
    }).catch(function (e) {
      $("buildShortlistBtn").disabled = false;
      $("shortlistError").textContent = e.message;
      $("shortlistTable").innerHTML = "";
    });
  });
  $("clearShortlistTermBtn").addEventListener("click", function () {
    $("shortlistTerm").textContent = "[idle] Log cleared.";
  });
  $("addToQueueBtn").addEventListener("click", function () {
    var slugs = [];
    document.querySelectorAll(".pick-chk:checked").forEach(function (c) {
      var p = shortlistPicks[parseInt(c.getAttribute("data-i"), 10)];
      if (p) slugs.push(p.slug);
    });
    post("/api/hunt/shortlist/add-to-queue", { slugs: slugs }).then(function (r) {
      $("shortlistMeta").textContent = "Added to queue, grouped by profile: " + Object.keys(r.groups || {}).map(function (g) { return g + " (" + r.groups[g].length + ")"; }).join(", ");
      /* Clear the shortlist table once the picks are queued, so the
         same picks cannot be added twice by accident. */
      $("shortlistTable").innerHTML = '<p class="muted">Added to queue.</p>';
      shortlistPicks = [];
      $("addToQueueBtn").disabled = true;
      loadQueue();
    }).catch(function (e) { $("shortlistError").textContent = e.message; });
  });
  function queueStatusPill(it) {
    if (it.already_audited) return chip("DEDUPE SKIP", "chip-neutral");
    var st = String(it.status || "queued").toLowerCase();
    var map = {
      queued: ["QUEUED", "chip-blue"],
      running: ["RUNNING", "chip-amber"],
      paused: ["PAUSED", "chip-amber"],
      done: ["DONE", "chip-green"],
      failed: ["FAILED", "chip-red"],
      stopped: ["STOPPED", "chip-neutral"],
      cancelled: ["CANCELLED", "chip-neutral"],
      skipped: ["SKIPPED", "chip-neutral"]
    };
    /* The done map also records "done (resumed — skipped)" and
       similar suffixed statuses. */
    var key = (st.indexOf("done") === 0) ? "done" : st;
    var m = map[key];
    if (m) return chip(m[0], m[1]);
    return chip(st.toUpperCase(), "chip-neutral");
  }
  function loadQueue() {
    api("/api/queue").then(function (q) {
      var items = q.items || [];
      var run = q.run || null;
      var remaining = run ? run.remaining : items.length;
      var runActive = run && (run.status === "running" || run.status === "paused");
      /* Live status banner (was hardcoded "Queue paused"): Running /
         Paused / Stopped + remaining count, from the queue-run job. */
      if (runActive) {
        $("queueStatusBanner").textContent = (run.status === "paused" ? "Queue paused" : "Queue running") +
          (run.current_slug ? " \u00b7 auditing " + run.current_slug : "") + " \u00b7 " + remaining + " remaining \u00b7 Dedupe active";
      } else if (run && (run.status === "done" || run.status === "failed" || run.status === "stopped" || run.status === "cancelled")) {
        $("queueStatusBanner").textContent = "Queue " + run.status + " \u00b7 " + remaining + " remaining \u00b7 Dedupe active";
      } else {
        $("queueStatusBanner").textContent = "Queue idle \u00b7 " + items.length + " item" + (items.length === 1 ? "" : "s") + " remaining \u00b7 Dedupe active";
      }
      $("runQueueBtn").disabled = !!runActive || !items.length;
      if (queuePollTimer) { clearTimeout(queuePollTimer); queuePollTimer = null; }
      if (runActive && currentView === "hunt") {
        queuePollTimer = setTimeout(loadQueue, 2000);
      }
      $("huntQueueList").innerHTML = items.length ? items.map(function (it, i) {
        var note = esc(it.status || "") + (it.already_audited ? " \u00b7 already audited " + esc(it.audited_version || "") : "") + (it.version && !it.already_audited ? " \u00b7 v" + esc(it.version) : "");
        return '<div class="audit-row" style="cursor:default;"><div style="min-width:0;flex:1;"><div class="slug-mono">#' + it.position + " " + esc(it.slug) + '</div><div class="meta-sub">' + note + '</div><div style="margin-top:4px;">' +
          (it.profiles || []).map(function (p) { return '<span class="chip chip-neutral">' + esc(p) + "</span>"; }).join("") + '</div></div>' +
          '<div style="display:flex;align-items:center;gap:4px;flex-shrink:0;">' +
          queueStatusPill(it) +
          '<button class="btn btn-sm" type="button" data-move="' + i + '" data-dir="-1"' + (i === 0 ? " disabled" : "") + ">\u2191</button>" +
          '<button class="btn btn-sm" type="button" data-move="' + i + '" data-dir="1"' + (i === items.length - 1 ? " disabled" : "") + ">\u2193</button>" +
          '<button class="btn btn-danger btn-sm" type="button" data-remove="' + esc(it.slug) + '">\u00d7</button></div></div>';
      }).join("") : '<p class="muted">Queue is empty.</p>';
      document.querySelectorAll("#huntQueueList [data-remove]").forEach(function (b) {
        b.addEventListener("click", function () {
          post("/api/queue", { action: "remove", slugs: [b.getAttribute("data-remove")] }).then(loadQueue).catch(function (e) { alert(e.message); });
        });
      });
      document.querySelectorAll("#huntQueueList [data-move]").forEach(function (b) {
        b.addEventListener("click", function () {
          var idx = parseInt(b.getAttribute("data-move"), 10), dir = parseInt(b.getAttribute("data-dir"), 10);
          var order = (q.items || []).map(function (it) { return it.slug; });
          var j = idx + dir;
          if (j < 0 || j >= order.length) return;
          var tmp = order[idx]; order[idx] = order[j]; order[j] = tmp;
          post("/api/queue", { action: "reorder", order: order }).then(loadQueue).catch(function (e) { alert(e.message); });
        });
      });
    }).catch(function (e) { $("huntQueueList").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>"; });
  }
  $("runQueueBtn").addEventListener("click", function () {
    $("runQueueBtn").disabled = true;
    /* The queue run reads the same Audit-form toggle as Start Audit:
       one flag, one place to set it. Default off. The queue preset
       comes from the Execution Order card's own selector. */
    post("/api/queue/run", { allow_destructive: $("destructiveChk").checked, preset: queuePreset }).then(function (job) {
      showToast(currentLang === "id" ? "Antrean berjalan" : "Queue running");
      loadQueue();
    }).catch(function (e) {
      $("runQueueBtn").disabled = false;
      alert(e.message);
      loadQueue();
    });
  });
  $("queueAddBtn").addEventListener("click", function () {
    var slugs = $("newQueueSlug").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
    if (!slugs.length) return;
    post("/api/queue", { action: "add", slugs: slugs }).then(function () { $("newQueueSlug").value = ""; loadQueue(); showToast("Added to queue"); }).catch(function (e) { alert(e.message); });
  });
  $("roundReportBtn").addEventListener("click", function () {
    post("/api/queue/round-report", {}).then(function (r) {
      $("roundReportContent").textContent = r.markdown || "";
      $("roundReportModal").classList.add("open");
    }).catch(function (e) { alert(e.message); });
  });
  $("closeRoundReportBtn").addEventListener("click", function () {
    $("roundReportModal").classList.remove("open");
  });
  $("roundReportModal").addEventListener("click", function (e) {
    if (e.target === $("roundReportModal")) $("roundReportModal").classList.remove("open");
  });
  $("copyRoundReportBtn").addEventListener("click", function () { copyTextById("roundReportContent"); });

  /* -- lab --------------------------------------------------------------- */
  function spinnerHtml(text) {
    return '<div class="spinner-wrap"><span class="spinner"></span><span>' + esc(text || "Loading\u2026") + "</span></div>";
  }
  function renderLab(d) {
      var s = d.status || {};
      var port = "";
      try { port = (d.lab_url || "").split(":").pop() || "8080"; } catch (e) { port = "8080"; }
      var badge = $("labMainBadge");
      if (s.up) { badge.className = "chip chip-green"; badge.innerHTML = '<span class="dot"></span>RUNNING (:' + esc(port) + ")"; }
      else { badge.className = "chip chip-red"; badge.innerHTML = '<span class="dot"></span>STOPPED'; }
      var info = d.info || {};
      $("labStatGrid").innerHTML =
        statCard("WordPress", info.wp_version || "?", d.lab_url || "") +
        statCard("PHP Runtime", info.php_version || "?", "") +
        statCard("MariaDB", s.mariadb ? "running" : "down", "Local socket") +
        statCard("wp-cli", info.wp_cli ? "present" : "missing", "");
      $("labStatus").innerHTML =
        row("Lab URL", '<span class="mono">' + esc(d.lab_url || "") + "</span>") +
        row("HTTP", s.http ? '<span class="mono">' + esc(s.http) + "</span>" : '<span class="health-bad">unreachable</span>') +
        row("WordPress", s.wordpress ? '<span class="health-ok">up</span>' : '<span class="health-bad">down</span>') +
        row("MariaDB", s.mariadb == null ? "unknown" : (s.mariadb ? '<span class="health-ok">running</span>' : '<span class="health-bad">not running</span>')) +
        row("PHP", s.php == null ? "unknown" : (s.php ? '<span class="health-ok">running</span>' : '<span class="health-bad">not running</span>'));
      var detected = d.detected_profile || [];
      var profNames = ["WooCommerce", "Multisite", "LMS"];
      var profKeys = { "WooCommerce": "woocommerce", "Multisite": "multisite", "LMS": "lms" };
      $("labProfileSeg").innerHTML = profNames.map(function (name) {
        var on = detected.indexOf(profKeys[name]) >= 0;
        return '<button class="seg-btn' + (on ? " active" : "") + '" type="button" disabled>' + name + "</button>";
      }).join("");
      $("labProfileNote").textContent = "For next queued target: " + (d.detected_for || "\u2014") + ". " + (d.multisite_note || "") +
        " Allow multisite auto: " + (d.allow_multisite_auto ? "ON" : "OFF (asks first)");
      $("labProfiles").innerHTML = (d.profiles || []).map(function (p) {
        return '<div class="card" style="margin-bottom:8px"><h3 class="mono">' + esc(p.name) + '</h3><p class="muted">' + esc(p.description || "") + "</p>" +
          (p.plan || []).map(function (line) { return '<div class="mono" style="font-size:12px">' + esc(line) + "</div>"; }).join("") + "</div>";
      }).join("") || '<p class="muted">No profiles available.</p>';
      $("labInfo").innerHTML =
        row("WordPress", '<span class="mono">' + esc(info.wp_version || "unknown") + "</span>") +
        row("PHP", '<span class="mono">' + esc(info.php_version || "unknown") + "</span>") +
        row("wp-cli", info.wp_cli ? '<span class="health-ok">present</span>' : '<span class="health-warn">missing</span>') +
        (info.errors || []).map(function (e) { return '<p class="error-text">' + esc(e) + "</p>"; }).join("");
  }
  function loadLab() {
    /* Render the last good data instantly; spinners only on the very
       first load, when there is nothing to show yet. The background
       refresh never wipes populated cards (the /api/lab call is
       slow — wp-cli + HTTP probes). */
    if (lastLab) {
      renderLab(lastLab);
    } else {
      $("labStatGrid").innerHTML = spinnerHtml("Loading lab status\u2026");
      $("labStatus").innerHTML = spinnerHtml("Loading lab status\u2026");
      $("labProfileSeg").innerHTML = spinnerHtml("Loading profiles\u2026");
      $("labProfiles").innerHTML = spinnerHtml("Loading profiles\u2026");
      $("labInfo").innerHTML = spinnerHtml("Loading lab info\u2026");
    }
    api("/api/lab").then(function (d) {
      lastLab = d;
      renderLab(d);
    }).catch(function (e) {
      /* On failure keep the old rendered data and surface the error
         in labStatus only. With no cached data yet, clear the
         spinners so no card sits on a spinner forever. */
      $("labStatus").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>";
      if (!lastLab) {
        $("labStatGrid").innerHTML = '<p class="muted">Lab data unavailable.</p>';
        $("labProfileSeg").innerHTML = "";
        $("labProfiles").innerHTML = '<p class="muted">Lab data unavailable.</p>';
        $("labInfo").innerHTML = '<p class="muted">Lab data unavailable.</p>';
      }
    });
  }
  $("doctorBtn").addEventListener("click", function () {
    $("doctorOutputBox").textContent = "Running doctor\u2026";
    api("/api/lab/doctor").then(function (d) {
      var s = d.summary || {};
      var lines = ["[doctor] Summary: " + (s.ok || 0) + " OK \u00b7 " + (s.warn || 0) + " WARN \u00b7 " + (s.fail || 0) + " FAIL"];
      (d.checks || []).forEach(function (c) {
        lines.push("[doctor] " + (c.name || "?") + " " + new Array(Math.max(1, 40 - String(c.name || "?").length)).join(".") + " " + String(c.status || "?").toUpperCase() + (c.detail ? " (" + c.detail + ")" : ""));
      });
      $("doctorOutputBox").textContent = lines.join("\n");
      loadLab();
    }).catch(function (e) { $("doctorOutputBox").textContent = "Doctor failed: " + e.message; });
  });

  /* -- corpus -------------------------------------------------------------- */
  function renderCorpus(d) {
    lastCorpus = d;
    var c = d.corpus || {};
    var tiers = c.tiers || {};
    var derived = d.derived || {};
    var f = d.freshness || {};
    var files = f.files || {};
    var oldest = 0;
    Object.keys(files).forEach(function (name) { oldest = Math.max(oldest, files[name].days_old || 0); });
    var stale = (f.stale_files || []).length;
    $("corpusStatGrid").innerHTML =
      statCard("CVE Records", c.total || 0, "Tier A: " + (tiers.A || tiers.a || 0) + " \u00b7 B: " + (tiers.B || tiers.b || 0) + " \u00b7 C: " + (tiers.C || tiers.c || 0)) +
      statCard("CVE IDs", c.cve_ids || 0, "unique CVE IDs") +
      statCard("Probes", derived["probe_library.json"] || 0, "probe library entries") +
      statCard("Freshness", oldest + "d", stale ? stale + " stale file" + (stale === 1 ? "" : "s") : "fresh");
    /* Second row: live engine totals (from get_cached_counts). */
    var eng = d.engine || {};
    $("corpusEngineGrid").innerHTML =
      statCard("Total Corpus", eng.total == null ? "\u2014" : eng.total, "probes + exploits + payloads + tactics + vectors") +
      statCard("Probes", eng.probes == null ? "\u2014" : eng.probes, "probe library") +
      statCard("Exploits", eng.exploits == null ? "\u2014" : eng.exploits, "template \u00d7 context \u00d7 param") +
      statCard("Payloads", eng.payloads == null ? "\u2014" : eng.payloads, "distinct payload strings") +
      statCard("Tactics", eng.tactics == null ? "\u2014" : eng.tactics, "mutation tactics") +
      statCard("Vectors", eng.vectors == null ? "\u2014" : eng.vectors, "attack matrix vectors");
    var rows = [
      ["CVE records", c.total || 0],
      ["CVE IDs", c.cve_ids || 0],
      ["Probes", derived["probe_library.json"] || 0],
      ["Derived files", Object.keys(derived).length]
    ];
    var diff = lastUpdateDb;
    $("corpusDiffBody").innerHTML = rows.map(function (r) {
      var after = "\u2014", delta = "\u2014";
      if (diff && r[0] === "CVE records") {
        after = diff.after;
        var dv = (diff.after || 0) - (diff.before || 0);
        delta = (dv > 0 ? "+" : "") + dv;
      }
      return '<tr><td class="slug-mono">' + r[0] + "</td><td>" + esc(r[1]) + "</td><td>" + esc(after) + '</td><td class="' + (String(delta).charAt(0) === "+" ? "log-ok" : "") + '">' + esc(delta) + "</td></tr>";
    }).join("");
  }
  function loadCorpus() {
    /* Same keep-old-data pattern as the Lab view: render the cached
       data instantly and refresh in the background; spinners only
       on the very first load. */
    if (!lastCorpus) {
      $("corpusStatGrid").innerHTML = spinnerHtml("Loading corpus\u2026");
      $("corpusEngineGrid").innerHTML = spinnerHtml("Loading engine totals\u2026");
    }
    api("/api/corpus").then(renderCorpus).catch(function (e) {
      if (lastCorpus) {
        showToast("Corpus refresh failed: " + e.message);
      } else {
        $("corpusStatGrid").innerHTML = '<p class="error-text">' + esc(e.message) + "</p>";
        $("corpusEngineGrid").innerHTML = '<p class="muted">Engine totals unavailable.</p>';
      }
    });
  }
  $("updateDbBtn").addEventListener("click", function () {
    $("updateDbOut").textContent = "update-db running in the background\u2026";
    post("/api/corpus/update-db", {}).then(function (job) {
      var id = job.id;
      var tm = setInterval(function () {
        api("/api/jobs/" + id).then(function (j) {
          if (j.status === "done" || j.status === "failed") {
            clearInterval(tm);
            var r = j.result || {};
            $("updateDbOut").textContent = "update-db " + j.status + ": before " + ((r.before || {}).total || "?") + " CVEs \u2192 after " + ((r.after || {}).total || "?") + " CVEs" + (j.error ? " \u00b7 " + j.error : "");
            if (j.status === "done" && r.before && r.after) {
              lastUpdateDb = { before: r.before.total || 0, after: r.after.total || 0 };
            }
            loadCorpus();
          }
        }).catch(function () { clearInterval(tm); });
      }, 2000);
    }).catch(function (e) { $("updateDbOut").textContent = e.message; });
  });

  /* -- settings ------------------------------------------------------------ */
  function loadSettings() {
    api("/api/settings").then(function (s) {
      var focus = s.severity_focus || {};
      $("settingsFocusRow").innerHTML = SEV_TOGGLE_META.map(function (m) {
        var on = !!focus[m[0]];
        return '<div class="toggle-row"><div><div class="slug-mono">' + m[1] + '</div><div class="meta-sub">' + m[2] + '</div></div>' +
          '<label class="switch"><input type="checkbox" class="settings-focus-chk" data-sev="' + m[0] + '" ' + (on ? "checked" : "") + ' /><span class="slider"></span></label></div>';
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
  $("settingsLang").addEventListener("change", function () { setLanguage($("settingsLang").value); });
  $("settingsGuiTheme").addEventListener("change", function () { setTheme($("settingsGuiTheme").value); });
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
      allow_multisite_auto: $("settingsMultisiteAuto").checked
    }).then(function (s) {
      $("settingsError").textContent = "";
      showSettingsPopup(true, "Your settings have been saved.");
      showToast(currentLang === "id" ? "Pengaturan disimpan" : "Settings saved");
      setTheme(s.gui_theme || "dark");
    }).catch(function (e) {
      $("settingsError").textContent = e.message;
      showSettingsPopup(false, e.message);
    });
  });

  /* -- keyboard shortcuts (concept: 1-8 switch views, / focuses audit) --- */
  document.addEventListener("keydown", function (e) {
    var tag = (e.target && e.target.tagName) || "";
    if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") {
      if (e.key === "Escape") e.target.blur();
      return;
    }
    if (e.key === "Escape") {
      $("roundReportModal").classList.remove("open");
      $("settingsModal").classList.remove("open");
      return;
    }
    if (e.key === "/") {
      e.preventDefault();
      showView("audit");
      setTimeout(function () { var el = $("auditSlugInput"); if (el) el.focus(); }, 50);
      return;
    }
    var num = parseInt(e.key, 10);
    if (num >= 1 && num <= SECTIONS.length) showView(SECTIONS[num - 1][0]);
  });
  window.addEventListener("resize", function () {
    if (!auditsExpanded && lastDashboard) renderRecentAudits(lastDashboard.recent_audits || []);
  });

  buildNav();
  showView("dashboard");
})();
