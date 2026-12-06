"""wp-audit — configuration & global constants.

All values here are static and safe to store in the repo. The only
exception is the lab dummy password in DUMMY_USERS: it is NOT a secret,
only local test accounts never used against non-local hosts.
"""

# Local WordPress lab URL (local machine). MUST be localhost — cli.py rejects
# other hosts before any dynamic audit runs.
LAB_URL = "http://127.0.0.1:8080"

# Hosts allowed for all lab/dynamic operations. Outside this list
# the tool refuses — never point probes at live sites.
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Dummy accounts for the local lab only.
# WARNING: the password below is LAB-ONLY — test accounts on the user's
# local WordPress (dummy data, no real data). Never use it to
# log in to any live site, and never copy it into another
# configuration. Format: username -> (role, password).
DUMMY_USERS = {
    "labadmin": ("administrator", "lab-admin-pass"),
    "labsub": ("subscriber", "lab-sub-pass"),
    "labcust": ("customer", "lab-cust-pass"),
    "labcontrib": ("contributor", "lab-contrib-pass"),
    "labauthor": ("author", "lab-author-pass"),
    "labeditor": ("editor", "lab-editor-pass"),
}

# --- External data sources (read-only, no mandatory API key) ---------------

# WordPress.org API v1.2 — plugin & theme info endpoint.
WPORG_PLUGIN_API = "https://api.wordpress.org/plugins/info/1.2/"
WPORG_THEME_API = "https://api.wordpress.org/themes/info/1.2/"
WPORG_PLUGIN_DOWNLOAD = "https://downloads.wordpress.org/plugin/{slug}.{version}.zip"
WPORG_THEME_DOWNLOAD = "https://downloads.wordpress.org/theme/{slug}.{version}.zip"

# Patchstack Vulnerability Database — has NO public API.
# fetch.py only scrapes HTML pages; fragile, can break if
# they change markup. A scrape failure must not fail the audit.
PATCHSTACK_DB_BASE = "https://patchstack.com/database"
PATCHSTACK_PLUGIN_URL = PATCHSTACK_DB_BASE + "/wordpress/plugin/{slug}"
PATCHSTACK_THEME_URL = PATCHSTACK_DB_BASE + "/wordpress/theme/{slug}"

# NVD API v2 — usable without a key but with a strict rate limit
# (5 requests / 30 seconds). With a key (env NVD_API_KEY) the limit rises.
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# WPScan API v3 — only used when a token is given (argument / env
# WPSCAN_TOKEN). A token is NEVER required.
WPSCAN_API_BASE = "https://wpscan.com/api/v3"
WPSCAN_PLUGIN_URL = WPSCAN_API_BASE + "/plugins/{slug}"
WPSCAN_THEME_URL = WPSCAN_API_BASE + "/themes/{slug}"

# --- Network -----------------------------------------------------------------

# Default timeout (seconds) for HTTP GET to public data sources.
HTTP_TIMEOUT = 20
# Default timeout (seconds) for one curl call to the lab.
CURL_TIMEOUT = 30

USER_AGENT = "wp-audit/1.2.0 (21xthSerenade; lab-only WordPress security audit)"

# --- Hunt rules -------------------------------------------------------
# Fallback lower installs bound, used only when the `hunt.min_installs`
# user setting cannot be read. 0 = no minimum (the install band is
# chosen by category; the Patchstack >=100 floor is enforced by the
# submission gate, not here). Below the threshold = warning, never a
# hard stop — the final decision stays with the user.
MIN_ACTIVE_INSTALLS = 0
# A plugin is considered stale if not updated for longer than this.
MAX_LAST_UPDATED_DAYS = 3 * 365
# Keywords in the latest release changelog that signal a security release
# (trap: Patchstack may lag behind in recording the newest release).
SECURITY_CHANGELOG_KEYWORDS = ("security", "vulnerability", "cve", "fix security")
