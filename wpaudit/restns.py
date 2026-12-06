"""Resolve REST namespaces written as PHP variables or constants.

Many plugins register their REST routes with a variable or a constant
instead of a string literal, e.g. Redirection::

    define( 'REDIRECTION_API_NAMESPACE', 'redirection/v1' );
    ...
    register_rest_route( $api_namespace, '/redirect', ... );

The static entry-point pattern only captures the raw first argument, so
without resolution every route of such a plugin is named
``$api_namespace/...`` -- a URL that does not exist, and every probe or
factory attempt against it 404s. This module resolves those tokens back
to the literal namespace they stand for.

Resolution order for one namespace token:

1. Literal -- already a ``namespace/vN`` string, returned as-is.
2. Symbol table -- ``define('NAME', 'value')``, ``$var = 'value'`` and
   ``const NAME = 'value'`` collected from the whole plugin tree.
   ``$api_namespace`` / ``REDIRECTION_API_NAMESPACE`` /
   ``self::REST_NAMESPACE`` all look up their bare name.
3. Single-namespace fallback -- when the token cannot be resolved
   directly (e.g. a constructor parameter that is only ever filled with
   one constant, as in Redirection) and the plugin defines exactly one
   namespace-looking value, use it. Documented heuristic, not a guess:
   with two or more candidates the token stays unresolved.
4. Otherwise the raw token is returned unchanged, so the failure stays
   visible in the probe log instead of silently probing a wrong URL.
"""

import os
import re

# define( 'NAME', 'value' ) / define( "NAME", "value" )
_DEFINE_RE = re.compile(
    r"""define\s*\(\s*['"]([A-Za-z0-9_]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)""")

# $var = 'value';  (simple string assignment, one line)
_ASSIGN_RE = re.compile(
    r"""(\$[A-Za-z0-9_]+)\s*=\s*['"]([^'"]+)['"]\s*;""")

# const NAME = 'value';
_CONST_RE = re.compile(
    r"""const\s+([A-Za-z0-9_]+)\s*=\s*['"]([^'"]+)['"]\s*;""")

# A value that looks like a REST namespace: something/vN, e.g. redirection/v1.
_NAMESPACE_VALUE_RE = re.compile(r"^[A-Za-z0-9_.\-]+\/v[0-9]+$")


def build_namespace_table(root_dir):
    """Collect namespace-like string values from a plugin tree.

    Returns a dict mapping a bare symbol name (``REDIRECTION_API_NAMESPACE``
    or ``$api_namespace``) to its literal value. Only values that look
    like a REST namespace (``something/vN``) are kept, so unrelated
    string constants never leak into route names.
    """
    table = {}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in sorted(filenames):
            if not name.lower().endswith(".php"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            for match in _DEFINE_RE.finditer(text):
                if _NAMESPACE_VALUE_RE.match(match.group(2)):
                    table.setdefault(match.group(1), match.group(2))
            for match in _ASSIGN_RE.finditer(text):
                if _NAMESPACE_VALUE_RE.match(match.group(2)):
                    table.setdefault(match.group(1), match.group(2))
            for match in _CONST_RE.finditer(text):
                if _NAMESPACE_VALUE_RE.match(match.group(2)):
                    table.setdefault(match.group(1), match.group(2))
    return table


def build_namespace_table_from_texts(texts):
    """Same as :func:`build_namespace_table`, from {path: text} pairs.

    Used by the static engine, which already holds every file's text in
    memory -- avoids re-reading the tree from disk.
    """
    table = {}
    for _path, text in sorted(texts.items()):
        if not isinstance(text, str):
            continue
        for match in _DEFINE_RE.finditer(text):
            if _NAMESPACE_VALUE_RE.match(match.group(2)):
                table.setdefault(match.group(1), match.group(2))
        for match in _ASSIGN_RE.finditer(text):
            if _NAMESPACE_VALUE_RE.match(match.group(2)):
                table.setdefault(match.group(1), match.group(2))
        for match in _CONST_RE.finditer(text):
            if _NAMESPACE_VALUE_RE.match(match.group(2)):
                table.setdefault(match.group(1), match.group(2))
    return table


def _bare_name(raw):
    """Strip quotes, whitespace, $ and Class:: prefixes from a token."""
    token = (raw or "").strip().strip("'\"")
    if "::" in token:
        token = token.split("::", 1)[1]
    return token


def _sample_group_inner(inner):
    """Pick one concrete value for a WP route regex group.

    Enum alternatives take their FIRST branch (``(?P<bulk>delete|enable|...>)``
    becomes ``delete`` -- the old code replaced every group with ``1``,
    which is not a valid value for an enum and 404d every bulk route).
    A plain literal (``(?P<bulk>delete)``) stays itself. Anything else
    (``\\d+``, ``[a-z0-9-]+``) becomes ``1``, which is valid inside
    those patterns.
    """
    text = (inner or "").strip()
    if "|" in text:
        first = text.split("|", 1)[0].strip().strip("()[]{}^$\\")
        if first:
            return first
    if re.fullmatch(r"[A-Za-z0-9_.\-]+", text):
        return text
    return "1"


def clean_rest_route(name):
    """Turn a register_rest_route name into a callable path.

    The name is namespace + route, e.g. ``demo/v1/items`` or
    ``demo/v1/items/(?P<id>[\\d]+)``. Regex groups are replaced with a
    concrete sample value (see :func:`_sample_group_inner`); the
    ``/wp-json/`` prefix is added when missing. Full ``/wp-json/...``
    paths pass through unchanged. Shared by the binder (probe targets)
    and the factory (create attempts) so both hit the same URLs.
    """
    text = str(name or "").strip().strip("'\"")
    text = re.sub(r"\(\?P<[^>]+>([^)]+)\)",
                  lambda m: _sample_group_inner(m.group(1)), text)
    text = re.sub(r"\(([^)]*)\)",
                  lambda m: _sample_group_inner(m.group(1)), text)
    text = text.lstrip("/")
    if not text.startswith("wp-json/"):
        text = "wp-json/" + text
    return "/" + text


def resolve_rest_namespace(raw, table):
    """Resolve one register_rest_route namespace token to a literal.

    ``table`` is a mapping from :func:`build_namespace_table`. A literal
    namespace passes through; a variable/constant resolves through the
    table; an unresolvable token falls back to the plugin's single
    defined namespace when there is exactly one; otherwise the raw
    token is returned unchanged.
    """
    token = (raw or "").strip().strip("'\"")
    if not token:
        return token
    # Literal namespace, e.g. 'redirection/v1' or 'my-plugin/v1'.
    if "/" in token and not token.startswith("$"):
        return token
    bare = _bare_name(token)
    table = table or {}
    if bare in table:
        return table[bare]
    if token in table:
        return table[token]
    # Single-namespace fallback: the token is a parameter (e.g. a
    # constructor argument) that is only ever filled with one constant.
    values = sorted({v for v in table.values()
                     if _NAMESPACE_VALUE_RE.match(v)})
    if len(values) == 1:
        return values[0]
    return token
