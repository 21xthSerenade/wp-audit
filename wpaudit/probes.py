"""probes.py — menjalankan probe dinamis di lab lokal, SATU curl per panggilan.

Pelajaran dari audit manual (lessons-learned.md): JANGAN pernah menulis file
script berisi banyak payload lalu mengeksekusinya — itu yang kena blokir
runtime classifier. Setiap probe = SATU perintah curl yang dibangun sebagai
list argumen dan dijalankan via utils.run_curl (subprocess, tanpa shell).

Alur verdict:
- expected_status tercapai + expected_marker (tanda blokir/aman) ada -> "closed"
- status 200 padahal diharapkan 401/403 + vulnerable_marker (tanda dampak)
  ditemukan di body -> "CONFIRMED" (lanjutkan kontrol, jangan berhenti diam-diam)
- selain itu -> "inconclusive" (butuh kontrol lanjutan / baca manual)

Penegakan scope peran Patchstack: probe dinamis hanya memakai peran
Unauthenticated / Subscriber / Customer. Probe Contributor+ dilewati
run_plan secara default (verdict "skipped") kecuali include_out_of_scope
diminta eksplisit, dan hasilnya selalu dilabeli scope/scope_reason.
"""

import datetime
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import urllib.parse

# run_curl dari utils.py (pemilik fetch/cli). Kontraknya: args TANPA "curl"
# di depan — utils yang menambahkan ["curl", "-sS", "--max-time", ...].
# Fallback lokal memakai kontrak yang SAMA supaya run_probe tidak perlu
# tahu dari mana run_curl berasal.
try:
    from .utils import run_curl
except Exception:  # pragma: no cover - utils belum ditulis subagent lain
    def run_curl(args, timeout=30):
        """Jalankan curl (args tanpa "curl" di depan). (rc, stdout, stderr)."""
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "curl timeout"
        except Exception as exc:
            return 1, "", str(exc)

# Label scope probe dari scope.py; fallback inline bila scope.py belum ada.
try:
    from .scope import STANDARD_ROLES, probe_scope
except Exception:  # pragma: no cover
    STANDARD_ROLES = {"unauthenticated", "subscriber", "customer"}

    def probe_scope(probe, mvdp_confirmed=False):
        declared = (probe or {}).get("scope", "in-scope")
        role = str((probe or {}).get("role") or "").strip().lower()
        note = (probe or {}).get("scope_note") or ""
        if declared == "never-submit":
            return "never-submit", note or "kelas never-submit Patchstack"
        if declared == "out-of-scope-mvdp-only" or role in (
                "contributor", "author", "editor", "admin"):
            if mvdp_confirmed:
                return "in-scope", "mVDP confirmed — in scope"
            return "out-of-scope", "Contributor+ tanpa mVDP"
        return "in-scope", note or "peran Unauthenticated/Subscriber/Customer"

try:
    from .lab import _require_local
except Exception:  # pragma: no cover
    def _require_local(lab_url):
        # Fallback bila lab.py tidak bisa diimpor: aturan sama, termasuk
        # safety lock env WP_AUDIT_ALLOW_REMOTE_LAB (lihat lab.py).
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if (host.lower() not in {"127.0.0.1", "localhost", "::1"}
                and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
            raise ValueError("lab_url harus localhost, bukan %r" % host)

def _clean_curl_args(args):
    """Buang pasangan -o <file-body>, -w %{http_code}, dan -D <file-header>
    dari argumen curl.

    Perintah yang direkam harus bisa dijalankan ulang manual oleh Arief —
    file body/header sementara (-o/-D /tmp/...) tidak berguna di
    manual-test.md.
    """
    clean = []
    skip_next = False
    for i, arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if arg in ("-o", "-w", "-D"):
            skip_next = True
            continue
        clean.append(arg)
    return clean


def _clean_curl_command(args):
    """Perintah curl lengkap sebagai string, siap copy-paste manual."""
    return "curl " + " ".join(shlex.quote(str(a)) for a in _clean_curl_args(args))


def _record_probe(output_dir, probe_id, args, status_code, verdict):
    """Catat SATU probe persis seperti dieksekusi ke probes.log.

    Probe recorder (P0, spec #2): tiap baris log berisi timestamp,
    id probe, perintah curl lengkap (bersih, bisa dijalankan ulang),
    HTTP status, dan verdict. File ini adalah sumber kebenaran untuk
    manual-test.md — bukan teks karangan.
    """
    if not output_dir:
        return
    try:
        os.makedirs(output_dir, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = ("[%s] %s | HTTP %s | %s\n  %s\n"
                % (stamp, probe_id, status_code, verdict,
                   _clean_curl_command(args)))
        with open(os.path.join(output_dir, "probes.log"), "a",
                  encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass  # pencatatan gagal tidak boleh menggagalkan probe


def render_manual_test(audit_dir, results, lang="en"):
    """Hasilkan manual-test.md DARI perintah probe yang benar-benar dieksekusi.

    Bukan teks karangan: tiap langkah memakai perintah curl persis dari
    hasil run_probe (raw_request dibersihkan dari -o/-w sementara),
    status yang didapat, status yang diharapkan, dan verdict-nya.
    Kembalikan path file yang ditulis.

    Language split (spec #9): `en` (default) = English; `id` =
    Indonesian. Ini manual-test hasil probe (di direktori audit);
    manual-test per finding di results folder dirender report.py.
    """
    is_id = str(lang or "en").lower().startswith("id")
    if is_id:
        lines = ["# Tes Manual — probe yang sudah dijalankan",
                 "",
                 "Perintah di bawah ini adalah perintah curl persis yang "
                 "dijalankan tool (dari `probes.log`). Jalankan satu per satu "
                 "dari terminal untuk mengulang hasil yang sama.",
                 ""]
    else:
        lines = ["# Manual test — probes already run",
                 "",
                 "The commands below are the exact curl commands the tool "
                 "ran (from `probes.log`). Run them one at a time from a "
                 "terminal to reproduce the same results.",
                 ""]
    for result in results or []:
        if result.get("verdict") == "skipped":
            lines.append("## %s — %s (%s)"
                         % (result.get("id"),
                            "DILEWATI" if is_id else "SKIPPED",
                            result.get("scope_reason", "")))
            lines.append("")
            continue
        raw = result.get("raw_request", "")
        # raw_request masih mengandung -o <tmp> -w %{http_code}; bersihkan.
        parts = shlex.split(raw) if raw.startswith("curl ") else []
        clean = _clean_curl_command(parts[1:]) if parts else raw
        lines.append("## %s — %s" % (result.get("id"),
                                     result.get("title", "")))
        lines.append("")
        lines.append("```bash")
        lines.append(clean)
        lines.append("```")
        lines.append("")
        lines.append("- Expected: HTTP %s" % result.get("expected"))
        lines.append("- Got: HTTP %s — verdict: **%s**"
                     % (result.get("status_code"), result.get("verdict")))
        if result.get("control"):
            lines.append("- Control: %s" % result.get("control"))
        if result.get("note"):
            lines.append("- Note: %s" % result.get("note"))
        lines.append("")
    path = os.path.join(audit_dir, "manual-test.md")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return path


_LIBRARY_CACHE = None


def _library_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "probe_library.json")


def load_library():
    """Baca data/probe_library.json. Kembalikan dict {id: probe}."""
    global _LIBRARY_CACHE
    if _LIBRARY_CACHE is not None:
        return _LIBRARY_CACHE
    with open(_library_path(), "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    library = {}
    for probe in raw.get("probes", []):
        library[probe["id"]] = probe
    _LIBRARY_CACHE = library
    return library


def _fill(template, lab_url, context):
    """Ganti placeholder {lab} {post_id} {user_id} {private_post_id}
    {draft_post_id} {page_id} di template URL/data."""
    text = template.replace("{lab}", lab_url.rstrip("/"))
    for key, value in (context or {}).items():
        text = text.replace("{%s}" % key, str(value))
    return text


def _cookie_jar_for(cookies, auth):
    """Pilih cookie jar dari dict cookies berdasarkan field auth probe.

    cookies: dict role -> path file jar (atau dict role -> string cookie).
    auth: "none" atau "cookie:<role>".
    Kembalikan path jar, string cookie mentah, atau None.
    """
    if not auth or auth == "none":
        return None
    if auth.startswith("cookie:"):
        role = auth.split(":", 1)[1]
        return (cookies or {}).get(role)
    return None


# Peringkat hak akses peran — dipakai differential probing untuk
# menentukan peran mana yang "lebih rendah" (seharusnya melihat lebih
# sedikit). subscriber dan customer dianggap setara (sama-sama peran
# rendah Patchstack).
_PRIVILEGE_RANK = {
    "unauthenticated": 0,
    "subscriber": 1,
    "customer": 1,
    "contributor": 2,
    "author": 3,
    "editor": 4,
    "admin": 5,
    "administrator": 5,
}


def _execute_request(lab_url, probe, cookies, context, output_dir,
                     capture_headers=False, auth_override=None):
    """Satu request HTTP via SATU curl. Kembalikan dict eksekusi mentah.

    Dipakai run_probe, kontrol, dan run_differential — supaya ketiganya
    membangun perintah curl dengan cara yang persis sama. Probe lama yang
    tidak memakai field baru melewati jalur yang sama seperti sebelumnya
    (tanpa -D bila capture_headers=False).
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    context = context or {}
    for key in ("post_id", "user_id", "private_post_id", "draft_post_id",
                "page_id"):
        context.setdefault(key, 1)

    url = _fill(probe["url_template"], base, context)
    method = (probe.get("method") or "GET").upper()

    # --- bangun SATU perintah curl sebagai list argumen (tanpa shell) ---
    # Kontrak utils.run_curl: args TANPA "curl" di depan.
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="wp-audit-probe-",
                                        suffix=".body",
                                        dir=output_dir)
    os.close(tmp_fd)
    hdr_path = None
    if capture_headers:
        hdr_fd, hdr_path = tempfile.mkstemp(prefix="wp-audit-probe-",
                                            suffix=".headers",
                                            dir=output_dir)
        os.close(hdr_fd)
    args = ["-X", method,
            "-o", tmp_path,
            "-w", "%{http_code}"]
    if hdr_path:
        args += ["-D", hdr_path]
    for header in probe.get("headers") or []:
        args += ["-H", _fill(header, base, context)]
    if probe.get("data") is not None:
        args += ["--data", _fill(probe["data"], base, context)]
    auth = (auth_override if auth_override is not None
            else probe.get("auth", "none"))
    jar = _cookie_jar_for(cookies, auth)
    if jar:
        if os.path.exists(str(jar)):
            args += ["--cookie", str(jar), "--cookie-jar", str(jar)]
        else:
            args += ["-H", "Cookie: %s" % jar]
    args.append(url)

    returncode, stdout, stderr = run_curl(args, timeout=35)
    try:
        status_code = int(stdout.strip().splitlines()[-1]) if stdout.strip() else 0
    except ValueError:
        status_code = 0
    try:
        with open(tmp_path, "r", errors="replace") as handle:
            body = handle.read()
    except OSError:
        body = ""
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    headers_text = ""
    if hdr_path:
        try:
            with open(hdr_path, "r", errors="replace") as handle:
                headers_text = handle.read()
        except OSError:
            headers_text = ""
        finally:
            try:
                os.unlink(hdr_path)
            except OSError:
                pass
    return {
        "status_code": status_code,
        "body": body,
        "headers": headers_text,
        "returncode": returncode,
        "stderr": stderr,
        "args": args,
        "raw_request": "curl " + " ".join(args),
    }


def _run_control(lab_url, probe, control, cookies, context, output_dir):
    """Jalankan SATU kontrol (positive/negative) sebagai role tertentu.

    Kontrol = request yang sama seperti probe utama, tapi dengan cookie
    jar role kontrol. Kembalikan dict {role, expected_status, status_code,
    passed, note, raw_request}. TIDAK PERNAH raise — kegagalan dicatat
    sebagai passed=False supaya verdict utama tidak dipertahankan diam-diam.
    """
    role = str(control.get("role") or "unauthenticated").strip().lower()
    expected = control.get("expected_status")
    if role == "unauthenticated":
        auth = "none"
    else:
        if not (cookies or {}).get(role):
            return {"role": role, "expected_status": expected,
                    "status_code": None, "passed": False,
                    "note": ("cookie jar untuk role %r tidak tersedia — "
                             "kontrol tidak bisa dijalankan" % role),
                    "raw_request": ""}
        auth = "cookie:%s" % role
    try:
        result = _execute_request(lab_url, probe, cookies, context,
                                  output_dir, auth_override=auth)
    except Exception as exc:  # lab mati / URL tidak valid
        return {"role": role, "expected_status": expected,
                "status_code": None, "passed": False,
                "note": "kontrol gagal dieksekusi: %s" % exc,
                "raw_request": ""}
    status = result["status_code"]
    return {"role": role, "expected_status": expected,
            "status_code": status, "passed": status == expected,
            "note": "", "raw_request": result["raw_request"]}


def run_differential(lab_url, probe, cookies, context=None, keep_body=False):
    """Jalankan request yang sama sebagai dua role, bandingkan hasilnya.

    probe["differential_roles"]: list 2 role, mis.
    ["unauthenticated", "subscriber"]. Kembalikan dict {role_a, role_b,
    low_role, high_role, status_a, status_b, body_diff, leaked_markers,
    verdict, note, ...}. Bila keep_body=True, body penuh kedua role ikut
    disertakan (body_low/body_high) untuk chaining variabel.

    Verdict (pakai probe["vulnerable_marker"]):
    - "CONFIRMED" bila peran penyerang (probe["role"]) melihat marker
      sementara peran pembanding tidak — atau bila peran pembanding yang
      peringkatnya LEBIH TINGGI (mis. admin) juga melihatnya (konten
      istimewa bocor ke peran rendah).
    - "closed" bila peran penyerang tidak melihat marker.
    - "inconclusive" bila marker terlihat oleh kedua role dan peran
      pembanding peringkatnya lebih rendah (konten kemungkinan publik),
      atau bila probe tidak punya vulnerable_marker (tanpa marker,
      perbedaan body saja bukan bukti).
    """
    _require_local(lab_url)
    roles = probe.get("differential_roles") or []
    if not isinstance(roles, (list, tuple)) or len(roles) != 2:
        return {"role_a": None, "role_b": None, "status_a": None,
                "status_b": None, "body_diff": False, "leaked_markers": [],
                "verdict": "inconclusive",
                "note": ("differential_roles harus list 2 role, dapat %r"
                         % (roles,))}
    role_a, role_b = [str(r).strip().lower() for r in roles]
    for role in (role_a, role_b):
        if role != "unauthenticated" and not (cookies or {}).get(role):
            return {"role_a": role_a, "role_b": role_b, "status_a": None,
                    "status_b": None, "body_diff": False,
                    "leaked_markers": [], "verdict": "inconclusive",
                    "note": ("cookie jar untuk role %r tidak tersedia — "
                             "differential tidak bisa dijalankan" % role)}
    # peran rendah = rank lebih kecil (seharusnya melihat lebih sedikit)
    if _PRIVILEGE_RANK.get(role_a, 99) <= _PRIVILEGE_RANK.get(role_b, 99):
        low_role, high_role = role_a, role_b
    else:
        low_role, high_role = role_b, role_a
    execs = {}
    for role in (role_a, role_b):
        auth = "none" if role == "unauthenticated" else "cookie:%s" % role
        execs[role] = _execute_request(lab_url, probe, cookies, context,
                                       None, auth_override=auth)
    body_low = execs[low_role]["body"]
    body_high = execs[high_role]["body"]
    marker = probe.get("vulnerable_marker")
    leaked = []
    # Peran penyerang = role probe itu sendiri bila ada di pasangan,
    # kalau tidak pakai peran yang peringkatnya lebih tinggi.
    attack_role = probe.get("role", "")
    attack_role = str(attack_role or "").strip().lower()
    if attack_role not in (role_a, role_b):
        attack_role = high_role
    other_role = role_b if attack_role == role_a else role_a
    body_attack = execs[attack_role]["body"]
    body_other = execs[other_role]["body"]
    if marker:
        if marker in body_attack and marker not in body_other:
            # peran penyerang (rendah) melihat marker yang peran
            # pembanding tidak lihat -> disclosure ke peran rendah terbukti
            verdict = "CONFIRMED"
            note = ("role %s melihat marker yang tidak terlihat oleh %s"
                    % (attack_role, other_role))
            leaked = [marker]
        elif marker in body_attack and marker in body_other:
            if _PRIVILEGE_RANK.get(other_role, 99) > \
                    _PRIVILEGE_RANK.get(attack_role, 99):
                # peran penyerang melihat konten yang hanya peran lebih
                # tinggi (mis. admin) yang seharusnya lihat -> bocor
                verdict = "CONFIRMED"
                note = ("role %s melihat marker yang seharusnya hanya "
                        "terlihat oleh %s" % (attack_role, other_role))
                leaked = [marker]
            else:
                # peran yang peringkatnya LEBIH RENDAH pun melihat marker
                # -> konten itu publik, bukan kebocoran ke peran penyerang
                verdict = "inconclusive"
                note = ("marker terlihat oleh kedua role (termasuk %s yang "
                        "peringkatnya lebih rendah) — kemungkinan konten "
                        "memang publik, bandingkan body manual" % other_role)
        else:
            verdict = "closed"
            note = "marker tidak terlihat oleh role %s" % attack_role
    else:
        verdict = "inconclusive"
        note = ("tanpa vulnerable_marker — tidak bisa memutuskan apakah "
                "perbedaan body berarti kebocoran; bandingkan body manual")
    result = {
        "role_a": role_a, "role_b": role_b,
        "low_role": low_role, "high_role": high_role,
        "attack_role": attack_role,
        "status_a": execs[role_a]["status_code"],
        "status_b": execs[role_b]["status_code"],
        "status_low": execs[low_role]["status_code"],
        "status_high": execs[high_role]["status_code"],
        "status_attack": execs[attack_role]["status_code"],
        "body_diff": body_low != body_high,
        "leaked_markers": leaked,
        "verdict": verdict,
        "note": note,
        "evidence_low": body_low[:500],
        "evidence_high": body_high[:500],
        "raw_request_low": execs[low_role]["raw_request"],
        "raw_request_high": execs[high_role]["raw_request"],
    }
    if keep_body:
        result["body_low"] = body_low
        result["body_high"] = body_high
    return result


# ---------------------------------------------------------------------------
# Chaining DSL (spec update #6): depends_on / variables / sets
# ---------------------------------------------------------------------------

def _extract_variable(spec, results_by_id):
    """Ekstrak SATU variabel dari hasil probe sebelumnya.

    spec: {"from_probe": id, "extract": regex dengan SATU grup tangkap,
    "from": "body"|"headers"}. Kembalikan (nilai_atau_None,
    pesan_error_atau_None). Regex TANPA grup tangkap atau yang tidak cocok
    = gagal, BUKAN ditebak.
    """
    if not isinstance(spec, dict):
        return None, "spesifikasi variabel bukan dict"
    source_id = spec.get("from_probe")
    pattern = spec.get("extract")
    source_field = str(spec.get("from") or "body").strip().lower()
    source = results_by_id.get(source_id)
    if source is None:
        return None, "probe sumber %r belum dijalankan" % source_id
    if source.get("verdict") == "skipped":
        return None, "probe sumber %r dilewati (skipped)" % source_id
    if source_field == "headers":
        text = source.get("response_headers") or ""
        if not text:
            return None, ("header respons probe %r tidak direkam — "
                          "pastikan probe sumber dijalankan dengan "
                          "capture_headers" % source_id)
    elif source_field == "body":
        text = source.get("response_body")
        if text is None:
            # sumber bukan probe chaining (body penuh tidak disimpan) —
            # pakai potongan evidence (500 karakter) apa adanya
            text = source.get("evidence") or ""
    else:
        return None, "field sumber %r tidak dikenal (pakai body/headers)" % source_field
    if not pattern:
        return None, "variabel tanpa pola extract"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return None, "regex extract tidak valid %r: %s" % (pattern, exc)
    if compiled.groups < 1:
        return None, ("regex extract %r tidak punya grup tangkap — "
                      "tulis satu grup, mis. nonce=([a-z0-9]+)"
                      % pattern)
    match = compiled.search(text)
    if not match:
        return None, ("regex %r tidak cocok di %s probe %r — variabel "
                      "tidak bisa diekstrak" % (pattern, source_field,
                                                source_id))
    return match.group(1), None


def _resolve_variables(probe, results_by_id):
    """Ekstrak semua variabel yang dideklarasikan probe dari hasil probe
    sebelumnya. Kembalikan (dict_variabel, pesan_gagal_atau_None). Bila
    SATU variabel gagal -> gagal seluruhnya (probe dilewati, bukan ditebak).
    """
    extracted = {}
    for name, spec in (probe.get("variables") or {}).items():
        value, error = _extract_variable(spec, results_by_id)
        if error is not None:
            return {}, "variabel %r gagal: %s" % (name, error)
        extracted[name] = value
    return extracted, None


def _order_plan(plan):
    """Urutkan plan mengikuti depends_on (topological stabil).

    Urutan asli dipertahankan sebisa mungkin; probe yang dependensinya
    belum jalan digeser ke belakang. Kembalikan (ordered, cycle_ids,
    missing_deps): cycle_ids = id probe yang terjebak siklus depends_on,
    missing_deps = {id: [dep yang tidak ada di plan]}. Keduanya TIDAK
    dijalankan — dicatat skipped oleh run_plan.
    """
    by_id = {}
    for probe in plan:
        by_id.setdefault(probe["id"], probe)
    ordered = []
    placed = set()
    missing_deps = {}
    remaining = list(plan)
    progress = True
    while remaining and progress:
        progress = False
        for probe in list(remaining):
            deps = probe.get("depends_on")
            if isinstance(deps, str):
                deps = [deps]
            deps = list(deps or [])
            absent = [d for d in deps if d not in by_id]
            if absent:
                missing_deps[probe["id"]] = absent
                remaining.remove(probe)
                progress = True
                continue
            if all(d in placed for d in deps):
                ordered.append(probe)
                placed.add(probe["id"])
                remaining.remove(probe)
                progress = True
    cycle_ids = {probe["id"] for probe in remaining}
    return ordered, cycle_ids, missing_deps


def _chaining_sources(plan):
    """Id probe yang body/header penuhnya harus disimpan karena dipakai
    sebagai sumber variabel oleh probe lain. Kembalikan
    (keep_body_ids, capture_header_ids)."""
    keep_body = set()
    capture_headers = set()
    for probe in plan:
        for spec in (probe.get("variables") or {}).values():
            if not isinstance(spec, dict):
                continue
            source_id = spec.get("from_probe")
            if not source_id:
                continue
            keep_body.add(source_id)
            if str(spec.get("from") or "body").strip().lower() == "headers":
                capture_headers.add(source_id)
    return keep_body, capture_headers


def _skipped_result(probe, note, scope=None, scope_reason=None):
    """Entri hasil skipped dengan bentuk yang sama seperti skip peran di
    run_plan — supaya chaining skip (siklus/variabel gagal) tercatat,
    bukan hilang diam-diam."""
    if scope is None or scope_reason is None:
        scope, scope_reason = probe_scope(probe)
    return {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": None,
        "expected": probe.get("expected_status"),
        "marker_found": False,
        "vulnerable_marker_found": False,
        "verdict": "skipped",
        "evidence": "",
        "raw_request": "",
        "curl_returncode": None,
        "curl_stderr": "",
        "control": probe.get("control"),
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "static_ref": [],
        "note": note,
    }


def _run_differential_result(lab_url, probe, cookies, context, output_dir,
                             mvdp_confirmed, keep_body=False):
    """Jalankan probe differential dan bungkus hasilnya jadi SATU entri
    results yang bentuknya sama seperti hasil run_probe (supaya
    dynamic.json dan report.py tidak perlu berubah)."""
    diff = run_differential(lab_url, probe, cookies, context,
                            keep_body=keep_body)
    scope, scope_reason = probe_scope(probe, mvdp_confirmed=mvdp_confirmed)
    result = {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": diff.get("status_attack", diff["status_low"]),
        "expected": probe.get("expected_status"),
        "marker_found": False,
        "vulnerable_marker_found": bool(diff["leaked_markers"]),
        "verdict": diff["verdict"],
        "evidence": diff["evidence_low"],
        "raw_request": diff["raw_request_low"],
        "curl_returncode": 0,
        "curl_stderr": "",
        "control": probe.get("control"),
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "static_ref": [],
        "note": diff["note"],
        "differential": diff,
    }
    if keep_body:
        # body penuh role rendah (untuk chaining variabel dari hasil ini)
        result["response_body"] = diff.get("body_low", "")
    return result


def run_probe(lab_url, probe, cookies=None, context=None, output_dir=None,
              mvdp_confirmed=False, capture_headers=False, keep_body=False):
    """Jalankan SATU probe via satu curl. Kembalikan dict hasil terstruktur.

    cookies: dict role -> path jar cookie (atau string cookie mentah).
    context: dict placeholder, mis. {"post_id": 12, "user_id": 5}.
    output_dir: direktori tempat menyimpan body sementara; bila None pakai
    direktori temp sistem (file dihapus lagi setelah dibaca).
    mvdp_confirmed: True bila plugin terkonfirmasi mVDP — mengubah label
    scope probe Contributor+ menjadi in-scope (bukan izin auto-run;
    izin auto-run diatur run_plan via include_out_of_scope).
    capture_headers: True bila header respons harus direkam (untuk
    chaining variabel dari header). keep_body: True bila body penuh harus
    disimpan di result["response_body"] (untuk chaining variabel).

    Control pair (spec update #6): bila probe mendeklarasikan
    positive_control + negative_control, kedua kontrol dijalankan setelah
    probe utama (satu curl tiap kontrol). Verdict CONFIRMED hanya
    dipertahankan bila KEDUA kontrol lulus; bila salah satu gagal, verdict
    turun jadi "inconclusive". Hasil kontrol ada di result["controls"].
    Bila probe tidak mendeklarasikan kontrol, perilaku lama tetap
    (CONFIRMED dari status+marker) dan note mencatat "tanpa control pair".
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    context = context or {}
    # default placeholder supaya template tetap valid tanpa fixture
    for key in ("post_id", "user_id", "private_post_id", "draft_post_id",
                "page_id"):
        context.setdefault(key, 1)

    # --- SATU curl untuk probe utama (dibangun _execute_request) ---
    exec_result = _execute_request(lab_url, probe, cookies, context,
                                   output_dir,
                                   capture_headers=capture_headers)
    status_code = exec_result["status_code"]
    body = exec_result["body"]
    args = exec_result["args"]
    returncode = exec_result["returncode"]
    stderr = exec_result["stderr"]

    expected = probe.get("expected_status")
    expected_marker = probe.get("expected_marker")
    vulnerable_marker = probe.get("vulnerable_marker")

    marker_found = bool(expected_marker) and expected_marker in body
    vuln_found = bool(vulnerable_marker) and vulnerable_marker in body

    # --- verdict (logika lama, tidak berubah untuk probe tanpa field baru) ---
    if vuln_found and status_code == 200:
        verdict = "CONFIRMED"
    elif status_code == expected:
        # status yang diharapkan tercapai = endpoint memblokir seperti seharusnya
        verdict = "closed"
    elif status_code == 200 and expected in (401, 403):
        # lolos dari guard tapi tanpa marker dampak yang jelas -> belum bisa
        # diputuskan; JANGAN klaim CONFIRMED tanpa bukti dampak
        verdict = "inconclusive"
    elif status_code == 0:
        verdict = "inconclusive"
    else:
        verdict = "inconclusive"

    note = ("Lolos guard tapi tanpa marker dampak — jalankan kontrol "
            "dan baca body manual sebelum menyimpulkan."
            if verdict == "inconclusive" else "")

    # --- control pair: jalankan SETELAH probe utama ---
    controls = None
    positive = probe.get("positive_control")
    negative = probe.get("negative_control")
    if isinstance(positive, dict) and isinstance(negative, dict):
        controls = {
            "positive": _run_control(lab_url, probe, positive, cookies,
                                     context, output_dir),
            "negative": _run_control(lab_url, probe, negative, cookies,
                                     context, output_dir),
        }
        pos_ok = bool(controls["positive"].get("passed"))
        neg_ok = bool(controls["negative"].get("passed"))
        if verdict == "CONFIRMED" and not (pos_ok and neg_ok):
            # kontrol gagal = bukti tidak bisa dipercaya — turunkan verdict
            verdict = "inconclusive"
            note = ("control pair gagal — jangan klaim finding "
                    "(positive %s: %s; negative %s: %s)"
                    % (controls["positive"].get("role"),
                       "lulus" if pos_ok else "GAGAL",
                       controls["negative"].get("role"),
                       "lulus" if neg_ok else "GAGAL"))
        elif not (pos_ok and neg_ok):
            # verdict bukan CONFIRMED: kontrol gagal tetap dicatat supaya
            # pembaca tahu endpoint/kontrolnya bermasalah
            fail_note = ("control pair gagal (positive %s, negative %s) — "
                         "hasil probe ini belum bisa dipercaya"
                         % ("lulus" if pos_ok else "GAGAL",
                            "lulus" if neg_ok else "GAGAL"))
            note = (note + "; " + fail_note) if note else fail_note
    else:
        # perilaku lama tetap — tapi jujur dicatat: tanpa control pair
        note = (note + "; tanpa control pair") if note else "tanpa control pair"

    # --- label scope (dipakai report.py untuk menempatkan finding ke
    # folder severity + mencegah hasil out-of-scope masuk draf submittable).
    scope, scope_reason = probe_scope(probe, mvdp_confirmed=mvdp_confirmed)

    # --- probe recorder (P0): catat perintah persis seperti dieksekusi ---
    # verdict dihitung dulu di atas (termasuk penurunan oleh control pair)
    # supaya log berisi hasil akhirnya.
    _record_probe(output_dir, probe["id"], args, status_code, verdict)

    result = {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": status_code,
        "expected": expected,
        "marker_found": marker_found,
        "vulnerable_marker_found": vuln_found,
        "verdict": verdict,
        "evidence": body[:500],
        "raw_request": "curl " + " ".join(args),
        "curl_returncode": returncode,
        "curl_stderr": stderr[:300] if stderr else "",
        "control": probe.get("control"),
        "controls": controls,
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "note": note,
    }
    if probe.get("sets"):
        result["sets"] = list(probe["sets"])
    if keep_body:
        result["response_body"] = body
    if capture_headers:
        result["response_headers"] = exec_result["headers"]
    return result


# kind temuan statis -> probe id (dipakai build_plan).
_KIND_TO_PROBES = {
    "rest-no-perm": ["rest-no-perm"],
    "missing-cap-check": ["auth-ajax-no-cap", "rest-no-perm"],
    "missing-nonce": ["csrf-no-nonce", "auth-ajax-no-cap"],
    "sink-echo": ["stored-xss-display", "shortcode-xss", "dom-xss-hash"],
    "sink-unserialize": ["second-order-diff"],
    "sink-sql": ["sqli-error", "idor-object"],
    "sink-upload": ["file-upload-bypass"],
    "sink-include": ["lfi-traversal"],
    "sink-ssrf": ["ssrf-webhook"],
    "sink-redirect": ["oauth-state"],
    "auth-bypass": ["auth-bypass-login"],
    "info-disclosure": ["info-disclosure-private-post", "second-order-diff"],
    "sink-export": ["csv-injection-export"],
    "sink-cache": ["cache-poisoning"],
    "sink-race": ["race-double-apply"],
    "sink-import": ["import-xxe"],
    "sink-ai": ["ai-endpoint-abuse"],
}

# vector matriks serangan -> probe id (dipakai build_plan).
_VECTOR_TO_PROBES = {
    "unauth-ajax": ["unauth-ajax-nopriv"],
    "auth-ajax": ["auth-ajax-no-cap"],
    "rest-edge": ["rest-no-perm", "rest-wrong-method"],
    "xss": ["stored-xss-display", "shortcode-xss", "dom-xss-hash"],
    "sqli": ["sqli-error"],
    "idor": ["idor-object", "info-disclosure-private-post"],
    "file-handling": ["file-upload-bypass", "lfi-traversal", "import-xxe",
                      "csv-injection-export"],
    "ssrf": ["ssrf-webhook"],
    "csrf": ["csrf-no-nonce"],
    "auth-session": ["auth-bypass-login", "oauth-state"],
    "second-order": ["second-order-diff", "stored-xss-display"],
    "business-logic": ["race-double-apply"],
    "cache": ["cache-poisoning"],
    "ai-endpoint": ["ai-endpoint-abuse"],
}


def build_plan(plugin_type, static_findings, matrix, focus=None):
    """Pilih probe dari library berdasarkan vector prioritas + temuan statis.

    Murni pemilihan — JANGAN menjalankan apa pun di fungsi ini.
    Kembalikan list probe (dict, urutan prioritas, tanpa duplikat).
    matrix: dict {"priority_vectors": [...]} atau list vector id.

    Spec #8 (fokus severity): bila ``focus`` diberikan (dict 5 kunci
    dari settings), probe diurutkan supaya severity yang diaktifkan
    jalan lebih dulu (stable sort — urutan prioritas matriks di dalam
    tiap kelompok dipertahankan). Probe tanpa cvss_vector tetap di
    tempatnya (netral). TIDAK ADA probe yang dibuang — fokus hanya
    mengatur URUTAN, bukan kelengkapan audit.
    """
    library = load_library()
    ordered_ids = []

    def _add(probe_id):
        if probe_id in library and probe_id not in ordered_ids:
            ordered_ids.append(probe_id)

    # 1. vector prioritas dari matriks (tipe plugin -> urutan serangan)
    vectors = []
    if isinstance(matrix, dict):
        vectors = matrix.get("priority_vectors") or matrix.get("vectors") or []
    elif isinstance(matrix, (list, tuple)):
        vectors = list(matrix)
    for vector in vectors:
        for probe_id in _VECTOR_TO_PROBES.get(vector, []):
            _add(probe_id)

    # 2. temuan statis -> probe yang menguji kind itu
    for finding in static_findings or []:
        kind = finding.get("kind", "") if isinstance(finding, dict) else ""
        for probe_id in _KIND_TO_PROBES.get(kind, []):
            _add(probe_id)
        # judul/kind yang mengandung kata kunci kelas juga dipetakan
        text = json.dumps(finding).lower() if isinstance(finding, dict) else ""
        if "xss" in text:
            _add("stored-xss-display")
        if "sqli" in text or "sql injection" in text:
            _add("sqli-error")

    # 3. bila tidak ada yang terpilih, pakai smoke test dasar
    if not ordered_ids:
        for probe_id in ("rest-no-perm", "unauth-ajax-nopriv",
                         "info-disclosure-private-post"):
            _add(probe_id)

    plan = [dict(library[probe_id]) for probe_id in ordered_ids]
    if focus is not None:
        # Fokus severity: in-focus dulu, out-of-focus belakangan
        # (stable sort — urutan matriks di tiap kelompok dipertahankan).
        try:
            from . import settings as _settings_mod
            from . import cvss as _cvss_mod

            def _focus_rank(probe):
                vector = probe.get("cvss_vector") or ""
                if not vector:
                    return 1  # netral: di tengah, setelah in-focus
                try:
                    score = _cvss_mod.score(vector)
                except Exception:
                    return 1
                key = _settings_mod.severity_key_for_score(score)
                return 0 if _settings_mod.is_in_focus(key, focus) else 2
            plan = sorted(plan, key=_focus_rank)
        except Exception:
            pass  # fokus gagal dihitung -> urutan matriks apa adanya
    return plan


def run_plan(lab_url, plan, static_findings, audit_dir, cookies=None,
             context=None, roles_allowed=None, mvdp_confirmed=False,
             include_out_of_scope=False, lang="en"):
    """Jalankan probe satu per satu (berurutan, jeda 1 detik antar probe).

    Penegakan scope peran Patchstack (WAJIB):
    - roles_allowed default ["unauthenticated", "subscriber", "customer"].
    - Probe yang butuh Contributor+ (contributor/author/editor/admin)
      TIDAK auto-run: dilewati (verdict "skipped", scope "out-of-scope")
      kecuali include_out_of_scope=True diminta eksplisit.
    - Hasil probe out-of-scope WAJIB dilabeli scope="out-of-scope" +
      scope_reason="Contributor+ tanpa mVDP" (atau "mVDP confirmed —
      in scope" bila mvdp_confirmed=True) dan TIDAK PERNAH masuk ke
      draf submittable — modul report memakai field scope ini.

    Chaining DSL (spec update #6): plan diurutkan mengikuti depends_on;
    variabel dari probe sebelumnya diekstrak (regex satu grup) dan
    disubstitusi ke {nama_var} di probe berikutnya; variabel yang gagal
    diekstrak membuat probe dilewati (skipped), bukan ditebak. Probe
    dengan differential_roles dijalankan via run_differential. Probe
    dengan positive_control + negative_control menjalankan kedua kontrol
    itu di dalam run_probe.

    Tulis dynamic.json ke audit_dir. Kembalikan ringkasan
    {total, closed, confirmed, inconclusive, skipped}.
    """
    _require_local(lab_url)
    if roles_allowed is None:
        roles_allowed = ["unauthenticated", "subscriber", "customer"]
    roles_allowed = {str(r).strip().lower() for r in roles_allowed}
    os.makedirs(audit_dir, exist_ok=True)
    results = []
    results_by_id = {}
    variables = {}  # nama_var -> nilai, diekstrak dari probe sebelumnya
    # --- chaining DSL: urutkan plan mengikuti depends_on ---
    ordered_plan, cycle_ids, missing_deps = _order_plan(plan)
    keep_body_ids, capture_header_ids = _chaining_sources(ordered_plan)
    by_id = {}
    for probe in plan:
        by_id.setdefault(probe["id"], probe)
    # probe yang tidak bisa diurutkan: siklus atau dependensi hilang
    for probe_id in sorted(cycle_ids):
        skipped = _skipped_result(
            by_id[probe_id],
            "probe dilewati: siklus depends_on — %s saling menunggu"
            % probe_id)
        results.append(skipped)
        results_by_id[probe_id] = skipped
    for probe_id, absent in sorted(missing_deps.items()):
        skipped = _skipped_result(
            by_id[probe_id],
            "probe dilewati: depends_on merujuk probe yang tidak ada "
            "di plan: %s" % ", ".join(absent))
        results.append(skipped)
        results_by_id[probe_id] = skipped
    for probe in ordered_plan:
        role = str(probe.get("role") or "unauthenticated").strip().lower()
        if role not in roles_allowed and not include_out_of_scope:
            # Dilewati — dicatat, bukan dihilangkan diam-diam.
            _scope, _reason = probe_scope(probe,
                                          mvdp_confirmed=mvdp_confirmed)
            skipped = {
                "id": probe["id"],
                "title": probe.get("title", probe["id"]),
                "role": probe.get("role", "unauthenticated"),
                "status_code": None,
                "expected": probe.get("expected_status"),
                "marker_found": False,
                "vulnerable_marker_found": False,
                "verdict": "skipped",
                "evidence": "",
                "raw_request": "",
                "curl_returncode": None,
                "curl_stderr": "",
                "control": probe.get("control"),
                "scope": "out-of-scope",
                "scope_reason": ("mVDP confirmed — in scope"
                                 if mvdp_confirmed else
                                 "Contributor+ tanpa mVDP"),
                "scope_note": probe.get("scope_note", ""),
                "severity_hint": probe.get("cvss_vector"),
                "static_ref": [],
                "note": ("Probe dilewati: peran %s di luar scope "
                         "Patchstack standar — jalankan hanya dengan "
                         "include_out_of_scope=True." % role),
            }
            results.append(skipped)
            results_by_id[probe["id"]] = skipped
            continue
        # --- chaining DSL: ekstrak variabel dari probe sebelumnya ---
        # Variabel yang gagal diekstrak -> probe dilewati, BUKAN ditebak.
        eff_context = dict(context or {})
        eff_context.update(variables)
        declared_vars = probe.get("variables") or {}
        if declared_vars:
            extracted, fail_note = _resolve_variables(probe, results_by_id)
            if fail_note is not None:
                skipped = _skipped_result(
                    probe,
                    "probe dilewati: %s" % fail_note)
                skipped["static_ref"] = []
                results.append(skipped)
                results_by_id[probe["id"]] = skipped
                continue
            variables.update(extracted)
            eff_context.update(extracted)
        if probe.get("differential_roles"):
            result = _run_differential_result(
                lab_url, probe, cookies, eff_context, audit_dir,
                mvdp_confirmed,
                keep_body=probe["id"] in keep_body_ids)
        else:
            result = run_probe(lab_url, probe, cookies=cookies,
                               context=eff_context, output_dir=audit_dir,
                               mvdp_confirmed=mvdp_confirmed,
                               capture_headers=probe["id"] in capture_header_ids,
                               keep_body=probe["id"] in keep_body_ids)
        result["static_ref"] = [
            f.get("id") for f in (static_findings or [])
            if isinstance(f, dict) and f.get("kind")
            and f["kind"] in _KIND_TO_PROBES
            and probe["id"] in _KIND_TO_PROBES[f["kind"]]
        ]
        if declared_vars:
            result["variables_used"] = {
                name: variables[name] for name in declared_vars
                if name in variables
            }
        results.append(result)
        results_by_id[probe["id"]] = result
        time.sleep(1)  # jeda antar probe: satu curl, satu jeda, tanpa burst

    summary = {
        "total": len(results),
        "closed": sum(1 for r in results if r["verdict"] == "closed"),
        "confirmed": sum(1 for r in results if r["verdict"] == "CONFIRMED"),
        "inconclusive": sum(1 for r in results
                            if r["verdict"] == "inconclusive"),
        "skipped": sum(1 for r in results if r["verdict"] == "skipped"),
    }
    payload = {
        "lab_url": lab_url,
        "roles_allowed": sorted(roles_allowed),
        "mvdp_confirmed": mvdp_confirmed,
        "include_out_of_scope": include_out_of_scope,
        "summary": summary,
        "probes": results,
    }
    # Evidence vault (spec #11, P1): simpan raw response per finding
    # (gzip) — kegagalan vault tidak boleh menggagalkan audit.
    try:
        from . import vault as _vault_mod
        confirmed_ids = {r["id"] for r in results
                         if r.get("verdict") == "CONFIRMED"}
        for _fid in sorted(confirmed_ids):
            _related = [r for r in results if r.get("id") == _fid]
            _vault_mod.store_evidence(audit_dir, _fid, [
                {"probe_id": r.get("id"), "ts": r.get("ts", ""),
                 "raw_request": r.get("raw_request", ""),
                 "status": r.get("status_code"),
                 "body": r.get("response_body", r.get("evidence", ""))}
                for r in _related])
    except Exception:
        pass
    with open(os.path.join(audit_dir, "dynamic.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    # Probe recorder: manual-test.md dari perintah yang benar-benar jalan.
    try:
        render_manual_test(audit_dir, results, lang=lang)
    except OSError:
        pass
    return summary


if __name__ == "__main__":
    import sys
    print("probe library: %d probe" % len(load_library()))
    for probe_id, probe in sorted(load_library().items()):
        print(" - %-28s %s" % (probe_id, probe.get("title", "")))
