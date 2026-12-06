"""Static engine wp-audit — audit statis plugin/tema WordPress.

Tugas modul ini: unduh zip plugin, petakan entry point, sapu sink,
silangkan keduanya jadi temuan kandidat, lalu tulis static.json.

Semua pola regex hidup di data/patterns.json (bukan hardcode di sini).
Python 3.8+ stdlib saja. Komentar Bahasa Indonesia supaya Arief bisa
belajar dari kode.

Jujur soal batas: ini ANALISIS STATIS. Temuan di sini berstatus
"candidate" — bukan bukti. Bukti hanya datang dari probe dinamis di lab.
"""

import hashlib
import json
import os
import re
import tempfile
import urllib.request
import zipfile

try:
    # utils.py milik subagent fetch/cli; kalau belum ada, fallback ke urllib.
    # Catatan: utils.http_get mengembalikan body TEKS sehingga tidak cocok
    # untuk mengunduh zip biner — download zip tetap pakai urllib di sini.
    from .utils import sha256_file as _utils_sha256
except Exception:  # pragma: no cover - utils belum tentu ada
    _utils_sha256 = None


# Direktori yang dianggap vendored (kode pihak ketiga, bukan first-party).
# Tetap dihitung dan tetap diaudit, tapi ditandai supaya laporan bisa
# membedakan "kode plugin sendiri" vs "library bawaan".
VENDORED_DIRS = {"vendor", "node_modules", "lib", "third-party", "third_party"}

# Berapa baris badan fungsi yang dibaca saat memeriksa gate (nonce/capability).
# Gate hampir selalu di awal handler; batas ini menjaga audit tetap cepat
# di plugin besar (mis. Yoast 200rb+ baris).
MAX_BODY_LINES = 80

# Blok baris setelah register_rest_route yang dibaca untuk mencari
# permission_callback (route sering ditulis multi-baris).
REST_BLOCK_LINES = 20

_PATTERNS = None


def _patterns_path():
    """Lokasi data/patterns.json relatif terhadap file ini."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "data", "patterns.json")


def load_patterns():
    """Muat dan compile pola dari data/patterns.json (cache di memori)."""
    global _PATTERNS
    if _PATTERNS is not None:
        return _PATTERNS
    path = _patterns_path()
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    compiled = {"entry_points": [], "sinks": [], "gates": []}
    for section in ("entry_points", "sinks", "gates"):
        for item in raw.get(section, []):
            entry = dict(item)
            entry["_re"] = re.compile(item["regex"])
            compiled[section].append(entry)
    _PATTERNS = compiled
    return _PATTERNS


def sha256_file(path):
    """Hitung SHA-256 sebuah file (pakai utils bila tersedia)."""
    if _utils_sha256 is not None:
        return _utils_sha256(path)
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_vendored(rel_path):
    """True bila path relatif melewati direktori vendored."""
    parts = rel_path.replace(os.sep, "/").split("/")
    return any(part in VENDORED_DIRS for part in parts)


def _read_lines(path):
    """Baca file teks, toleran terhadap encoding rusak."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _clean_callback(raw):
    """Bersihkan ekspresi callback mentah jadi nama fungsi/metode.

    Contoh: "'my_handler'" -> "my_handler",
    "$this->my_method" -> "my_method",
    "My_Class::my_method" -> "My_Class::my_method".
    """
    raw = (raw or "").strip().strip(",").strip()
    raw = raw.strip("'\"")
    if "->" in raw:
        raw = raw.split("->", 1)[1].strip()
    return raw.strip("'\" ")


def _extract_callback(match, pattern):
    """Ambil nama callback dari match sesuai konfigurasi grup pola."""
    if pattern.get("callback_value"):
        return pattern["callback_value"]
    groups = pattern.get("callback_groups")
    if groups:
        parts = [match.group(g) for g in groups if match.group(g)]
        return "::".join(parts)
    group = pattern.get("callback_group")
    if group is not None and match.group(group):
        return _clean_callback(match.group(group))
    return None


def _extract_name(match, pattern):
    """Ambil nama entry point (action/route/slug) dari match.

    Tiap bagian dibersihkan dari spasi dan tanda kutip, karena argumen
    route bisa berupa string literal ('/path') maupun konstanta
    (self::REST_NAMESPACE).
    """
    groups = pattern.get("name_groups")
    if groups:
        parts = []
        for g in groups:
            raw = match.group(g)
            if raw:
                parts.append(raw.strip().strip("'\""))
        return "".join(parts)
    group = pattern.get("name_group", 1)
    return match.group(group)


def _extract_capability(match, pattern):
    """Ambil capability dari match bila pola menyediakannya."""
    group = pattern.get("capability_group")
    if group is not None:
        return match.group(group)
    return None


def _find_functions(php_files):
    """Indeks semua definisi fungsi/metode: nama -> (file, baris_mulai).

    Dipakai untuk menemukan badan callback. Nama metode dicatat tanpa
    nama kelas (pencarian "function method(") karena callback array
    Class::method tetap bisa dipetakan ke definisinya.
    """
    func_re = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    index = {}
    for path in php_files:
        try:
            lines = _read_lines(path)
        except OSError:
            continue
        for i, line in enumerate(lines):
            match = func_re.search(line)
            if match:
                # Simpan definisi pertama saja; duplikat nama fungsi di PHP
                # adalah fatal error, jadi definisi pertama sudah cukup.
                index.setdefault(match.group(1), (path, i))
    return index


def _extract_body(lines, start_idx, max_lines=MAX_BODY_LINES):
    """Ambil badan fungsi dari baris definisi sampai kurung tutup seimbang.

    Menghitung { dan } secara kasar (tanpa parser PHP penuh — string yang
    berisi kurung bisa mengacaukan hitungan, tapi untuk mencari gate di
    awal handler ini sudah cukup). Berhenti di max_lines bila kurung
    tidak kunjung seimbang.
    """
    body = []
    depth = 0
    started = False
    for line in lines[start_idx:start_idx + max_lines]:
        body.append(line)
        depth += line.count("{") - line.count("}")
        if "{" in line:
            started = True
        if started and depth <= 0:
            break
    return "\n".join(body)


def _analyze_gates(body_text, patterns):
    """Periksa gate keamanan di dalam badan handler.

    Mengembalikan: ada nonce (fungsi apa), ada capability check
    (capability apa), ada permission_callback (apakah __return_true).
    """
    gates = {
        "has_nonce": False,
        "nonce_funcs": [],
        "has_cap_check": False,
        "capabilities": [],
        "has_permission_callback": False,
        "permission_callback_true": False,
    }
    for gate in patterns["gates"]:
        match = gate["_re"].search(body_text)
        if not match:
            continue
        name = gate["name"]
        if name in ("check_ajax_referer", "wp_verify_nonce",
                    "check_admin_referer"):
            gates["has_nonce"] = True
            gates["nonce_funcs"].append(name)
        elif name == "current_user_can":
            gates["has_cap_check"] = True
            cap = match.group(1) if match.lastindex else None
            if cap and cap not in gates["capabilities"]:
                gates["capabilities"].append(cap)
        elif name == "permission_callback":
            gates["has_permission_callback"] = True
        elif name == "permission_callback_true":
            gates["permission_callback_true"] = True
    return gates


def _lowest_role(entry_kind):
    """Peran terendah yang bisa mencapai entry point jenis ini."""
    if entry_kind in ("ajax-nopriv", "admin-post-nopriv", "rest"):
        return "unauthenticated"
    if entry_kind in ("ajax-auth", "admin-post", "admin-action", "init"):
        return "subscriber"
    # shortcode/menu/cron/activation: bukan permukaan auth langsung.
    return "subscriber"


def _snippet(lines, line_idx, context=2):
    """Kutipan kode maks 5 baris: baris temuan + 2 baris konteks."""
    start = max(0, line_idx - context)
    end = min(len(lines), line_idx + context + 1)
    return "\n".join(lines[start:end])


def download_and_extract(slug, url, dest=None, sha256_expected=None):
    """Unduh zip plugin dan extract ke dest/<slug>/, kembalikan root dir.

    Tanda tangan lentur supaya cocok dengan dua pemanggil:
    - download_and_extract(slug, url, dest)
    - download_and_extract(slug, url, sha256_expected, dest)  (ARCHITECTURE.md)
    Bila argumen ke-3 terlihat seperti hash SHA-256 (64 hex) dan argumen
    ke-4 terlihat seperti path, keduanya ditukar otomatis.

    Catatan jujur soal hash: wordpress.org API TIDAK menyediakan hash
    resmi untuk zip plugin. Jadi hash yang dicatat di hasil adalah hash
    dari file yang diunduh — verifikasi berarti: hash tercatat di
    static.json dan bisa dibandingkan saat mengunduh ulang versi yang
    sama. Bila sha256_expected diberikan dan tidak cocok, unduhan
    ditolak (ValueError) karena file mungkin berubah/rusak di jalan.
    """
    # Tangani pemanggilan gaya ARCHITECTURE.md (hash dulu, dest belakangan).
    if isinstance(dest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", dest or ""):
        dest, sha256_expected = sha256_expected, dest
    if dest is None:
        dest = os.path.join(tempfile.gettempdir(), "wp-audit-downloads")
    os.makedirs(dest, exist_ok=True)

    zip_path = os.path.join(dest, slug + ".zip")
    # Disk-space guard (spec #8): cek ruang kosong sebelum unduh.
    # < 50 MB -> stop (OSError); 50-200 MB -> lanjut dengan peringatan
    # di stdout (tidak bisa log ke progress.log dari sini).
    from .utils import download_binary, check_disk_space
    _ok, _free, _key = check_disk_space(dest)
    if not _ok:
        raise OSError(
            "ruang disk tersisa %d MB di %s (di bawah 50 MB) — unduhan "
            "dibatalkan. Jalankan `wp-audit clean` dulu." % (_free, dest))
    if _key == "disk_low_warn":
        print("PERINGATAN: ruang disk tersisa %d MB di %s (di bawah "
              "200 MB) — lanjut, tapi jalankan `wp-audit clean` bila "
              "bisa." % (_free, dest))
    # Unduh biner dengan retry + resume (utils.download_binary) — unduhan
    # sekali jalan tidak stabil lewat egress proxy (IncompleteRead).
    # Bila file zip sudah ada dan lengkap dari unduhan sebelumnya, pakai
    # ulang (hash dicatat di bawah); hapus dulu bila ukurannya 0.
    if os.path.exists(zip_path) and os.path.getsize(zip_path) == 0:
        os.unlink(zip_path)
    download_binary(url, zip_path)
    actual_sha256 = sha256_file(zip_path)
    if sha256_expected and sha256_expected.lower() != actual_sha256.lower():
        raise ValueError(
            "SHA-256 zip %s tidak cocok: diharapkan %s, didapat %s"
            % (slug, sha256_expected, actual_sha256)
        )
    # Guard kedua sebelum ekstrak: ekstrak butuh ~2x ukuran zip.
    _zip_mb = os.path.getsize(zip_path) // (1024 * 1024)
    _ok, _free, _key = check_disk_space(dest, min_free_mb=_zip_mb * 2 + 50,
                                        hard_min_mb=50)
    if not _ok:
        raise OSError(
            "ruang disk tersisa %d MB di %s — ekstrak %s (%d MB) "
            "dibatalkan. Jalankan `wp-audit clean` dulu."
            % (_free, dest, slug, _zip_mb))

    # Extract dengan guard zip slip: tolak anggota zip yang keluar dari
    # direktori tujuan (path absolut atau mengandung ..).
    root_dir = os.path.join(dest, slug)
    os.makedirs(root_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        # Bila semua file berbagi satu direktori teratas (lazimnya nama
        # slug), kupas komponen pertama itu supaya root = dest/<slug>/.
        first_parts = set()
        for m in members:
            parts = m.filename.replace("\\", "/").split("/")
            if len(parts) > 1:
                first_parts.add(parts[0])
        strip_top = len(first_parts) == 1
        top = next(iter(first_parts)) if strip_top else None
        for member in members:
            rel = member.filename.replace("\\", "/")
            if strip_top and rel.startswith(top + "/"):
                rel = rel[len(top) + 1:]
            if not rel:
                continue
            target = os.path.realpath(os.path.join(root_dir, rel))
            if os.path.commonpath([target, os.path.realpath(root_dir)]) != \
                    os.path.realpath(root_dir):
                # Zip slip: lewati anggota berbahaya, jangan extract.
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as out:
                out.write(src.read())
    return root_dir


def analyze(root_dir):
    """Analisis statis sebuah direktori plugin yang sudah di-extract.

    Mengembalikan dict dengan counts, entry_points, sinks, findings,
    dan daftar file terbesar. Temuan berstatus "candidate" — belum bukti.
    """
    patterns = load_patterns()
    root_dir = os.path.abspath(root_dir)

    # --- Kumpulkan semua file PHP + hitung baris -------------------------
    php_files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Jangan masuk ke direktori tersembunyi (.git, .svn).
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if name.lower().endswith(".php"):
                php_files.append(os.path.join(dirpath, name))
    php_files.sort()

    files_lines = {}  # path -> list baris (dipakai ulang di bawah)
    total_files = len(php_files)
    total_lines = 0
    fp_files = 0
    fp_lines = 0
    vendored_files = 0
    vendored_lines = 0
    file_sizes = []  # (baris, path_relatif)
    for path in php_files:
        try:
            lines = _read_lines(path)
        except OSError:
            continue
        files_lines[path] = lines
        rel = os.path.relpath(path, root_dir)
        n = len(lines)
        total_lines += n
        file_sizes.append((n, rel))
        if _is_vendored(rel):
            vendored_files += 1
            vendored_lines += n
        else:
            fp_files += 1
            fp_lines += n
    file_sizes.sort(reverse=True)
    largest_files = [
        {"file": rel, "lines": n} for n, rel in file_sizes[:10]
    ]

    func_index = _find_functions(php_files)

    # --- Petakan entry point + sapu sink, file per file ------------------
    entry_points = []
    sinks = []
    seen_entries = set()
    # Peta hook -> callback dari semua add_action (untuk resolve cron
    # dan callback yang didaftarkan terpisah dari penjadwalannya).
    hook_callbacks = {}
    add_action_re = re.compile(
        r"add_action\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]?([A-Za-z0-9_\\\\:]+)['\"]?"
    )

    for path in php_files:
        lines = files_lines.get(path)
        if lines is None:
            continue
        rel = os.path.relpath(path, root_dir)
        for i, line in enumerate(lines):
            # Lewati baris komentar penuh (//, *, #): pola di dalam komentar
            # bukan kode — mis. "// echo $_GET" tidak boleh jadi sink.
            stripped = line.strip()
            if stripped.startswith(("//", "*", "#")):
                continue
            hook_m = add_action_re.search(line)
            if hook_m:
                hook_callbacks.setdefault(hook_m.group(1),
                                          _clean_callback(hook_m.group(2)))
            for pat in patterns["entry_points"]:
                # REST ditangani terpisah di bawah (level file) karena
                # panggilannya sering multi-baris.
                if pat["kind"] == "rest":
                    continue
                match = pat["_re"].search(line)
                if not match:
                    continue
                kind = pat["kind"]
                name = _extract_name(match, pat)
                callback = _extract_callback(match, pat)
                capability = _extract_capability(match, pat)
                key = (kind, name, rel, i)
                if key in seen_entries:
                    continue
                seen_entries.add(key)
                entry = {
                    "type": kind,
                    "name": name,
                    "callback": callback,
                    "file": rel,
                    "line": i + 1,
                    "snippet": line.strip(),
                    "capability": capability,
                    "role": _lowest_role(kind),
                }
                entry_points.append(entry)
            for pat in patterns["sinks"]:
                match = pat["_re"].search(line)
                if not match:
                    continue
                sinks.append({
                    "kind": pat["kind"],
                    "pattern": pat["name"],
                    "file": rel,
                    "line": i + 1,
                    "snippet": _snippet(lines, i),
                    "severity_hint": pat.get("severity_hint", "medium"),
                    "note": pat.get("note", ""),
                })

        # register_rest_route sering ditulis multi-baris (namespace di
        # baris 1, route di baris 2, array argumen di baris berikut) —
        # jadi cari di level isi file, bukan per baris.
        rest_pat = next(
            (p for p in patterns["entry_points"] if p["kind"] == "rest"),
            None)
        if rest_pat is not None:
            content = "\n".join(lines)
            for match in rest_pat["_re"].finditer(content):
                line_idx = content[:match.start()].count("\n")
                name = _extract_name(match, rest_pat)
                key = ("rest", name, rel, line_idx)
                if key in seen_entries:
                    continue
                seen_entries.add(key)
                block = "\n".join(lines[line_idx:line_idx + REST_BLOCK_LINES])
                entry = {
                    "type": "rest",
                    "name": name,
                    "callback": None,
                    "file": rel,
                    "line": line_idx + 1,
                    "snippet": lines[line_idx].strip(),
                    "capability": None,
                    "role": _lowest_role("rest"),
                    "permission_callback": bool(
                        re.search(r"['\"]permission_callback['\"]\s*=>",
                                  block)),
                    "permission_callback_true": bool(
                        re.search(
                            r"['\"]permission_callback['\"]\s*=>\s*['\"]?"
                            r"__return_true['\"]?", block)),
                }
                # Callback bisa berbentuk string ('fn'), array
                # (array('Class', 'method')) maupun short array
                # ([ $this, 'method' ]) — coba ketiganya.
                cb_m = re.search(
                    r"['\"]callback['\"]\s*=>\s*(?:(?:array\s*\(|\[)"
                    r"\s*[^,]*,\s*)?['\"]?"
                    r"([A-Za-z0-9_\\\\:]+)['\"]?",
                    block)
                if cb_m:
                    entry["callback"] = _clean_callback(cb_m.group(1))
                entry_points.append(entry)

    # --- Resolve callback + periksa gate tiap entry point ----------------
    for entry in entry_points:
        callback = entry.get("callback")
        if not callback and entry["type"] == "cron":
            # Cron: callback = handler yang di-add_action-kan ke hook itu.
            callback = hook_callbacks.get(entry["name"])
            entry["callback"] = callback
        gates = {
            "has_nonce": False, "nonce_funcs": [], "has_cap_check": False,
            "capabilities": [], "has_permission_callback": False,
            "permission_callback_true": False,
        }
        body_found = False
        if callback == "{closure}":
            # Closure inline: baca baris-baris setelah add_action.
            path = os.path.join(root_dir, entry["file"])
            lines = files_lines.get(path, [])
            start = entry["line"] - 1
            body = _extract_body(lines, start)
            gates = _analyze_gates(body, patterns)
            body_found = True
        elif callback:
            short = callback.split("::")[-1].split("\\")[-1]
            found = func_index.get(short) or func_index.get(callback)
            if found:
                fpath, fstart = found
                flines = files_lines.get(fpath)
                if flines is not None:
                    gates = _analyze_gates(
                        _extract_body(flines, fstart), patterns)
                    body_found = True
        entry["gates"] = gates
        entry["body_found"] = body_found
        if gates["capabilities"]:
            entry["capability"] = gates["capabilities"][0]
        if entry["type"] == "rest":
            # permission_callback dari blok route lebih akurat daripada
            # dari badan callback (callback tidak berisi permission check).
            gates["has_permission_callback"] = entry.get(
                "permission_callback", False)
            gates["permission_callback_true"] = entry.get(
                "permission_callback_true", False)

    # --- Silangkan entry point x gate -> temuan kandidat -----------------
    findings = []

    def _new_finding(kind, title, entry, hypothesis, guard, missing):
        nonce = "n/a"
        if kind == "missing-nonce":
            nonce = "none"
        elif entry["gates"]["has_nonce"]:
            nonce = "obtainable"
        elif kind == "missing-cap-check":
            nonce = "none"
        return {
            "id": "",  # diisi setelah semua temuan terkumpul
            "kind": kind,
            "title": title,
            "file": entry["file"],
            "line": entry["line"],
            "snippet": entry.get("snippet", ""),
            "role": entry["role"],
            "nonce": nonce,
            "hypothesis": hypothesis,
            "guard": guard,
            "missing_condition": missing,
            "status": "candidate",
        }

    for entry in entry_points:
        kind = entry["type"]
        gates = entry["gates"]
        name = entry["name"]
        # AJAX / admin-post / admin-action: tanpa capability check =
        # broken access control untuk role terendah yang bisa mencapai.
        if kind in ("ajax-auth", "ajax-nopriv", "admin-post",
                    "admin-post-nopriv", "admin-action"):
            if entry["body_found"] and not gates["has_cap_check"]:
                findings.append(_new_finding(
                    "missing-cap-check",
                    "Handler %s tanpa capability check" % name, entry,
                    "Handler %s (%s) tidak memanggil current_user_can(), "
                    "jadi role %s bisa memicu logika di dalamnya."
                    % (name, entry.get("callback") or "?", entry["role"]),
                    "belum dicek dinamis",
                    "perlu bukti curl bahwa role %s bisa memanggil %s "
                    "dan memicu dampak (bukan sekadar 200/0)."
                    % (entry["role"], name)))
            if entry["body_found"] and not gates["has_nonce"]:
                findings.append(_new_finding(
                    "missing-nonce",
                    "Handler %s tanpa nonce check" % name, entry,
                    "Handler %s tidak memverifikasi nonce "
                    "(check_ajax_referer/wp_verify_nonce), jadi rentan "
                    "CSRF bila aksinya mengubah state." % name,
                    "belum dicek dinamis",
                    "perlu bukti curl: satu request lintas-situs tanpa "
                    "nonce tetap mengubah state (single-step, dampak "
                    "signifikan)."))
        # REST tanpa permission_callback (atau __return_true) = publik.
        if kind == "rest":
            if (not gates["has_permission_callback"]
                    or gates["permission_callback_true"]):
                why = ("permission_callback = __return_true"
                       if gates["permission_callback_true"]
                       else "tanpa permission_callback")
                findings.append(_new_finding(
                    "rest-no-perm",
                    "REST route %s publik (%s)" % (name, why), entry,
                    "Route %s tidak punya permission_callback yang "
                    "membatasi, jadi siapa pun (tanpa login) bisa "
                    "memanggil callback %s."
                    % (name, entry.get("callback") or "?"),
                    "belum dicek dinamis",
                    "perlu bukti curl: GET/POST tanpa login ke route ini "
                    "mengembalikan data / mengubah state."))

    # --- Sink dengan input user langsung -> temuan kandidat ---------------
    # Hanya pola bertanda user_input (data/patterns.json) yang naik jadi
    # temuan; sink lain tetap tercatat di daftar sinks untuk dibaca manual.
    sink_patterns = {p["name"]: p for p in patterns["sinks"]}
    for sink in sinks:
        pat = sink_patterns.get(sink["pattern"], {})
        if not pat.get("user_input"):
            continue
        # Sink di kode vendored (mis. include di Composer ClassLoader)
        # bukan permukaan plugin sendiri — tetap tercatat di daftar sinks,
        # tapi jangan naik jadi temuan.
        if _is_vendored(sink["file"]):
            continue
        # Echo yang sudah di-escape di baris yang sama bukan temuan.
        if sink["kind"] == "sink-echo":
            line_text = sink["snippet"]
            if re.search(r"\b(esc_html|esc_attr|esc_url|wp_kses)\s*\(",
                         line_text):
                continue
        findings.append({
            "id": "",
            "kind": sink["kind"],
            "title": "Sink %s dengan input user di %s:%d"
                     % (sink["pattern"], sink["file"], sink["line"]),
            "file": sink["file"],
            "line": sink["line"],
            "snippet": sink["snippet"],
            "role": "unauthenticated",
            "nonce": "n/a",
            "hypothesis": pat.get("note", ""),
            "guard": "belum dicek dinamis",
            "missing_condition": "perlu dipetakan entry point mana yang "
                                 "mencapai sink ini dan dibuktikan dengan "
                                 "curl dari role terendah; peran di sini "
                                 "masih asumsi awal, bukan hasil penelusuran.",
            "status": "candidate",
        })

    # Deduplikasi (kind + file + line yang sama) lalu beri ID S1, S2, ...
    deduped = []
    seen = set()
    for finding in findings:
        key = (finding["kind"], finding["file"], finding["line"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    for idx, finding in enumerate(deduped, start=1):
        finding["id"] = "S%d" % idx

    return {
        "files": total_files,
        "lines": total_lines,
        "first_party": {"files": fp_files, "lines": fp_lines},
        "vendored": {"files": vendored_files, "lines": vendored_lines},
        "largest_files": largest_files,
        "counts": {
            "entry_points": len(entry_points),
            "sinks": len(sinks),
            "findings": len(deduped),
        },
        "entry_points": entry_points,
        "sinks": sinks,
        "findings": deduped,
    }


# Peta kata kunci deskripsi CVE -> jenis sink yang dicari di kode.
# Dipakai verify_cve_history. Ini HEURISTIK, bukan bukti: tidak
# ditemukannya pola sink hanya berarti "kemungkinan sudah diperbaiki".
_CVE_KEYWORDS = [
    (("cross-site scripting", "xss", "stored xss", "reflected xss"),
     ("sink-echo",)),
    (("sql injection", "sqli"), ("sink-sql",)),
    (("object injection", "unserialize", "deserialization"),
     ("sink-unserialize",)),
    (("local file inclusion", "lfi", "path traversal",
      "directory traversal", "arbitrary file"), ("sink-include",)),
    (("remote code execution", "rce", "code injection", "code execution"),
     ("sink-eval", "sink-create-function")),
    (("ssrf", "server-side request forgery", "server side request forgery"),
     ("sink-ssrf", "sink-file-get")),
    (("file upload", "arbitrary file upload"), ("sink-upload",)),
    (("privilege escalation", "broken access", "missing authorization",
      "authorization bypass"), ()),
    (("authentication bypass", "auth bypass"), ()),
]


def verify_cve_history(root_dir, cve_list):
    """Verifikasi kasar riwayat CVE: apakah pola sink-nya masih ada.

    Untuk tiap CVE ({id, description}), cari kata kunci kelas bug di
    deskripsi, lalu cek apakah sink terkait masih ditemukan di kode.
    - Pola sink TIDAK ditemukan -> "likely-fixed (pattern not found)"
    - Pola sink ditemukan -> "needs-manual-review"
    - Kelas bug tanpa pemetaan sink (mis. privilege escalation murni
      soal gate, bukan sink) -> "needs-manual-review" dengan alasan jujur.
    Bila cve_list kosong, kembalikan [].
    """
    if not cve_list:
        return []
    patterns = load_patterns()
    # Sapu sink sekali saja, kumpulkan jenis sink yang ditemukan.
    found_kinds = set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if not name.lower().endswith(".php"):
                continue
            try:
                lines = _read_lines(os.path.join(dirpath, name))
            except OSError:
                continue
            for line in lines:
                for pat in patterns["sinks"]:
                    if pat["_re"].search(line):
                        found_kinds.add(pat["kind"])
    results = []
    for cve in cve_list:
        cve_id = cve.get("id", "?")
        desc = (cve.get("description") or "").lower()
        matched_kinds = set()
        matched_kw = []
        for keywords, kinds in _CVE_KEYWORDS:
            for kw in keywords:
                if kw in desc:
                    matched_kw.append(kw)
                    matched_kinds.update(kinds)
                    break
        present = sorted(matched_kinds & found_kinds)
        if not matched_kinds:
            verdict = "needs-manual-review"
            reason = ("Kelas bug tidak terpetakan ke pola sink "
                      "(biasanya soal gate/role, bukan sink) — cek manual "
                      "di changelog dan diff versi.")
        elif present:
            verdict = "needs-manual-review"
            reason = ("Pola sink terkait masih ada di kode: %s — cek manual "
                      "apakah sink itu benar-benar dari CVE ini atau sudah "
                      "diamankan (sanitasi/escape/prepare) di sekitarnya."
                      % ", ".join(present))
        else:
            verdict = "likely-fixed (pattern not found)"
            reason = ("Pola sink untuk kelas ini (%s) tidak ditemukan lagi "
                      "di kode — kemungkinan sudah diperbaiki, tapi ini "
                      "heuristik: pastikan lewat changelog/diff versi."
                      % ", ".join(sorted(matched_kinds)))
        results.append({
            "id": cve_id,
            "description": cve.get("description", ""),
            "keywords": matched_kw,
            "sink_kinds": sorted(matched_kinds),
            "sink_kinds_present": present,
            "verdict": verdict,
            "reason": reason,
        })
    return results


def run_static(audit_dir, slug, zip_url, cve_list=None):
    """Orkestrasi statis: download -> analyze -> (opsional) CVE -> static.json.

    Menulis static.json ke audit_dir dan mengembalikan dict hasil yang
    sama (plus slug, zip_url, sha256, root_dir, cve_verification).
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    source_dir = os.path.join(audit_dir, "source")
    root_dir = download_and_extract(slug, zip_url, source_dir)
    zip_path = os.path.join(source_dir, slug + ".zip")
    result = analyze(root_dir)
    result["slug"] = slug
    result["zip_url"] = zip_url
    result["sha256"] = sha256_file(zip_path) if os.path.exists(zip_path) else ""
    # Catatan jujur: wordpress.org tidak menyediakan hash resmi, jadi
    # hash ini adalah hash file yang diunduh (lihat download_and_extract).
    result["sha256_note"] = (
        "Hash dari file yang diunduh; wordpress.org tidak menyediakan "
        "hash resmi. Bandingkan saat unduh ulang untuk verifikasi.")
    result["root_dir"] = os.path.relpath(root_dir, audit_dir)
    result["cve_verification"] = verify_cve_history(
        root_dir, cve_list or [])
    out_path = os.path.join(audit_dir, "static.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    result["static_json"] = out_path
    return result


if __name__ == "__main__":
    # Pemakaian manual: python -m wpaudit.static <root_dir_plugin>
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    summary = analyze(target)
    print(json.dumps({
        "files": summary["files"],
        "lines": summary["lines"],
        "first_party": summary["first_party"],
        "vendored": summary["vendored"],
        "counts": summary["counts"],
        "findings": summary["findings"],
    }, indent=2, ensure_ascii=False))
