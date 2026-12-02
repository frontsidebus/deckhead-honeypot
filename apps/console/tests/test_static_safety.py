"""Stored XSS is the top risk for this app: every string it shows came from an attacker.

The front end is only allowed to put data into the page through text nodes and an attribute
allowlist (static/js/dom.js). These tests ban the DOM sinks that parse strings as markup or code
anywhere in the shipped JavaScript, and check the page itself is compatible with the strict CSP.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
JS_FILES = sorted(STATIC.rglob("*.js"))

BANNED = {
    "innerHTML": r"\binnerHTML\b",
    "outerHTML": r"\bouterHTML\b",
    "insertAdjacentHTML": r"\binsertAdjacentHTML\b",
    "document.write": r"\bdocument\s*\.\s*write(ln)?\b",
    "eval": r"\beval\s*\(",
    "Function constructor": r"\bnew\s+Function\b|\bFunction\s*\(",
    "string timers": r"\bset(Timeout|Interval)\s*\(\s*[\"'`]",
    "DOMParser": r"\bDOMParser\b|\bparseFromString\b",
    "createContextualFragment": r"\bcreateContextualFragment\b",
    "setHTML": r"\bsetHTML(Unsafe)?\b",
    "srcdoc": r"\bsrcdoc\s*=",
    "javascript: URL": r"javascript\s*:",
    "inline handler property": r"\.\s*on[a-z]+\s*=[^=]",
    "setAttribute with a handler or style": r"setAttribute\s*\(\s*[\"'`](on[a-z]+|style|href|src)[\"'`]",
    "cssText": r"\bcssText\b",
    "remote import": r"\bimport\s*\(|from\s+[\"'`](https?:)?//",
    "location assignment from data": r"\blocation\s*\.\s*(href|assign|replace)\b",
    "window.open": r"\bwindow\s*\.\s*open\b",
}


def _code(path: Path) -> str:
    """Source with comments removed, so prose about a sink does not trip the check."""
    text = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
    return re.sub(r"(^|[^:])//[^\n]*", r"\1", text)


def test_javascript_is_shipped():
    names = {p.relative_to(STATIC).as_posix() for p in JS_FILES}
    assert {"js/main.js", "js/dom.js", "js/table.js", "js/charts.js", "js/views/search.js", "js/views/sources.js",
            "js/views/map.js", "js/geo/mapmath.js", "js/geo/land.js"} <= names  # fmt: skip


def test_map_tab_is_wired_and_its_geometry_is_data_only():
    html = (STATIC / "index.html").read_text()
    assert 'id="tab-map" href="#/map"' in html
    assert re.search(r'VIEWS = \[[^\]]*"map"', (STATIC / "js" / "state.js").read_text())
    assert 'from "./views/map.js"' in (STATIC / "js" / "main.js").read_text()
    # the generated outline is numbers only: after its header comment, nothing but three exported constants
    land = _code(STATIC / "js" / "geo" / "land.js")
    assert re.fullmatch(r"\s*export const SCALE = \d+;\s*export const LAND = \[[\d\s,\[\]-]+\];\s*export const BORDERS = \[[\d\s,\[\]-]+\];\s*", land)
    assert (STATIC / "js" / "geo" / "land.js").stat().st_size <= 150_000
    # the map draws through the DOM helpers and the canvas API; the attribution link goes through link()
    view = _code(STATIC / "js" / "views" / "map.js")
    assert "attributionUrl(" in view and "link(href" in view and "createElementNS" not in view


@pytest.mark.parametrize("path", JS_FILES, ids=lambda p: p.relative_to(STATIC).as_posix())
def test_no_markup_or_code_sinks(path):
    code = _code(path)
    for name, pattern in BANNED.items():
        m = re.search(pattern, code)
        assert m is None, f"{path.name}: {name} is not allowed ({m.group(0)!r})"


def test_the_check_itself_catches_sinks():
    samples = ['x.innerHTML = a', 'el.insertAdjacentHTML("beforeend", s)', "document.write(s)", "node.onclick = f", 'n.setAttribute("onclick", s)',
               'n.setAttribute("href", u)', "eval(s)", 'setTimeout("x()", 1)', "new Function(s)", 'a.href = "javascript:alert(1)"', "location.href = u",
               'import("https://x.example.test/a.js")']  # fmt: skip
    for s in samples:
        assert any(re.search(p, s) for p in BANNED.values()), s
    for ok in ("node.textContent = s", "a.href = url.href", "if (a.onclick == null) {}", 'el("button", { type: "button" })', "row.replaceChildren(x)"):
        assert not any(re.search(p, ok) for p in BANNED.values()), ok


def test_href_is_only_assigned_in_the_two_vetted_places():
    """`.href =` appears only in dom.js `link()` (hash routes and https URLs) and for the export blob URL."""
    uses = {p.relative_to(STATIC).as_posix(): len(re.findall(r"\.href\s*=[^=]", _code(p))) for p in JS_FILES}
    assert {k: v for k, v in uses.items() if v} == {"js/dom.js": 2, "js/table.js": 1}


def test_dom_helper_blocks_dangerous_attributes():
    dom = (STATIC / "js" / "dom.js").read_text()
    m = re.search(r"const BLOCKED_ATTR = /(.+)/i;", dom)
    assert m, "dom.js must keep its attribute blocklist"
    blocked = re.compile(m.group(1), re.I)
    for attr in ("onclick", "onerror", "ONLOAD", "style", "href", "src", "srcdoc", "formaction", "xlink:href"):
        assert blocked.search(attr), attr
    for attr in ("class", "title", "aria-label", "role", "type", "colspan", "data-tab", "d", "viewBox", "hidden"):
        assert not blocked.search(attr), attr
    assert "protocol !== \"https:\"" in dom and 't.startsWith("#/")' in dom


def test_index_html_is_csp_clean():
    html = (STATIC / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "no inline scripts"
    assert not re.search(r"<style\b", html) and not re.search(r"\sstyle\s*=", html), "no inline styles"
    assert not re.search(r"\son[a-z]+\s*=", html, re.I), "no inline event handlers"
    refs = re.findall(r"""(?:src|href)=["']([^"']+)["']""", html)
    assert refs and all(r.startswith(("/static/", "#", "data:image/svg+xml,")) for r in refs), refs
    assert 'DECKHEAD<span class="slash">//</span>CONSOLE' in html
    assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", html), "no third-party origins"


def test_css_is_self_contained():
    css = (STATIC / "app.css").read_text()
    assert "@import" not in css and "expression(" not in css
    urls = re.findall(r"url\(([^)]+)\)", css)
    assert urls and all(u.strip("\"'").startswith("/static/fonts/") for u in urls)
    for token, value in (("--cp-bg", "#07070d"), ("--cp-panel", "#0f0f1a"), ("--cp-panel-2", "#161627"), ("--cp-border", "#2a2a45"),
                         ("--cp-text", "#e6e6f0"), ("--cp-muted", "#8a8aa8"), ("--cp-cyan", "#00f0ff"), ("--cp-magenta", "#ff2a6d"),
                         ("--cp-yellow", "#fcee0a"), ("--cp-green", "#39ff14"), ("--cp-red", "#ff3b3b"), ("--cp-purple", "#b026ff")):  # fmt: skip
        assert re.search(rf"{token}:\s*{value};", css), token
    assert "prefers-reduced-motion" in css and "backdrop-filter:" not in css
    for block in re.findall(r"@keyframes\s+\w+\s*\{((?:[^{}]*\{[^{}]*\})+)\s*\}", css):
        props = set(re.findall(r"([a-z-]+)\s*:", re.sub(r"[\d.]+%|from|to", "", block)))
        assert props <= {"opacity", "transform"}, f"keyframes may animate only opacity/transform, found {props}"


def test_fonts_and_licences_are_shipped():
    fonts = {p.name for p in (STATIC / "fonts").iterdir()}
    assert {"LICENSE-inter.txt", "LICENSE-jetbrains-mono.txt", "LICENSE-orbitron.txt"} <= fonts
    assert sum(n.endswith(".woff2") for n in fonts) == 5
