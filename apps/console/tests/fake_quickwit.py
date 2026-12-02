"""A small in-memory stand-in for the parts of Quickwit 0.9 the console uses.

Its response shapes were copied from a real quickwit/quickwit:0.9.3: descending sort unless
`sort_by` starts with "-", date_histogram keys in milliseconds, datetime `max` in nanoseconds.
It understands just enough of the query language for the console's own queries: `*`, `f:*`,
`f:value`, `f:"phrase"`, `f:<n` (and `<=`, `>`, `>=`), AND / OR / NOT and parentheses.

Matching follows the tokenizer each field has in `mgmt/quickwit/indexes/*.yaml`, read at import:
a `raw` field (and every dynamic one) matches only its whole value, case-sensitively; a `default`
field is cut into lower-cased alphanumeric runs and a term or phrase matches those tokens in
sequence, so it finds neither a substring of a token nor anything in a raw field but the exact value.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

import httpx
import yaml

from deckhead_console.events import as_list, get, parse_ts

_TOKEN = re.compile(r'\s*(\(|\)|AND\b|OR\b|NOT\b|[A-Za-z_][\w.\-]*:(?:"(?:[^"\\]|\\.)*"|\*|[^\s()]+)|\*)')
_SEARCH = re.compile(r"^/api/v1/([^/]+)/search$")
_DESCRIBE = re.compile(r"^/api/v1/indexes/([^/]+)/describe$")
_INTERVAL = {"s": 1, "m": 60, "h": 3600, "d": 86400}


_MAPPINGS = Path(__file__).resolve().parents[3] / "mgmt" / "quickwit" / "indexes"


def _tokenized(mappings: list[dict[str, Any]], prefix: str = "") -> set[str]:
    out: set[str] = set()
    for m in mappings:
        if m.get("type") == "object":
            out |= _tokenized(m.get("field_mappings", []), f"{prefix}{m['name']}.")
        elif m.get("tokenizer") == "default":
            out.add(prefix + m["name"])
    return out


TOKENIZED: dict[str, set[str]] = {
    (cfg := yaml.safe_load(p.read_text()))["index_id"]: _tokenized(cfg["doc_mapping"]["field_mappings"])
    for p in sorted(_MAPPINGS.glob("*.yaml"))
}


def words(text: str) -> list[str]:
    """Quickwit's `default` tokenizer: split on anything that is not a letter or digit, lower-case."""
    return re.findall(r"[^\W_]+", text.lower())


def _has_phrase(haystack: list[str], needle: list[str]) -> bool:
    n = len(needle)
    return n > 0 and any(haystack[i : i + n] == needle for i in range(len(haystack) - n + 1))


class QueryError(ValueError):
    pass


def _tokens(q: str) -> list[str]:
    out, pos = [], 0
    while pos < len(q):
        if q[pos:].strip() == "":
            break
        m = _TOKEN.match(q, pos)
        if not m:
            raise QueryError(q)
        out.append(m.group(1))
        pos = m.end()
    return out


def compile_query(q: str, tokenized: frozenset[str] | set[str] = frozenset()):
    toks = _tokens(q)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def expr():
        left = term_and()
        while peek() == "OR":
            take()
            right = term_and()
            left = (lambda a, b: lambda d: a(d) or b(d))(left, right)
        return left

    def term_and():
        left = unary()
        while peek() == "AND" or (peek() not in (None, ")", "OR")):
            if peek() == "AND":
                take()
            right = unary()
            left = (lambda a, b: lambda d: a(d) and b(d))(left, right)
        return left

    def unary():
        t = peek()
        if t is None:
            raise QueryError(q)
        if t == "NOT":
            take()
            inner = unary()
            return lambda d: not inner(d)
        if t == "(":
            take()
            inner = expr()
            if peek() != ")":
                raise QueryError(q)
            take()
            return inner
        if t in (")", "AND", "OR"):
            raise QueryError(q)
        take()
        if t == "*":
            return lambda d: True
        name, _, value = t.partition(":")
        if value == "*":
            return lambda d: get(d, name) not in (None, [], "")
        if m := re.fullmatch(r"(<=|>=|<|>)(-?\d+)", value):
            op, n = {"<": int.__lt__, "<=": int.__le__, ">": int.__gt__, ">=": int.__ge__}[m.group(1)], int(m.group(2))
            return lambda d: any(isinstance(v, int) and op(v, n) for v in as_list(get(d, name)))
        if value.startswith('"'):
            value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if name in tokenized:
            want = words(value)
            return lambda d: any(_has_phrase(words(str(v)), want) for v in as_list(get(d, name)))
        return lambda d: any(str(v) == value for v in as_list(get(d, name)))

    fn = expr()
    if pos != len(toks):
        raise QueryError(q)
    return fn


def _agg(spec: dict[str, Any], docs: list[dict[str, Any]]) -> dict[str, Any]:
    sub = spec.get("aggs", {})
    if "terms" in spec:
        name, size = spec["terms"]["field"], spec["terms"].get("size", 10)
        groups: dict[Any, list[dict[str, Any]]] = {}
        for d in docs:
            for v in as_list(get(d, name)):
                groups.setdefault(v, []).append(d)
        ranked = sorted(groups.items(), key=lambda kv: (-len(kv[1]), str(kv[0])))
        return {
            "buckets": [{"key": k, "doc_count": len(v), **{n: _agg(s, v) for n, s in sub.items()}} for k, v in ranked[:size]],
            "sum_other_doc_count": sum(len(v) for _, v in ranked[size:]),
            "doc_count_error_upper_bound": 0,
        }
    if "date_histogram" in spec:
        iv = spec["date_histogram"]["fixed_interval"]
        step = int(iv[:-1]) * _INTERVAL[iv[-1]]
        counts: dict[int, int] = {}
        for d in docs:
            t = parse_ts(d.get("timestamp"))
            if t is not None:
                counts[int(t // step) * step] = counts.get(int(t // step) * step, 0) + 1
        return {"buckets": [{"key": float(k * 1000), "doc_count": n} for k, n in sorted(counts.items())]}
    if "max" in spec:
        ts = [t for d in docs if (t := parse_ts(get(d, spec["max"]["field"]))) is not None]
        return {"value": max(ts) * 1e9 if ts else None}
    if "cardinality" in spec:
        return {"value": float(len({str(v) for d in docs for v in as_list(get(d, spec["cardinality"]["field"]))}))}
    raise QueryError("unsupported aggregation")


def _count_buckets(node: Any) -> int:
    if isinstance(node, list):
        return sum(_count_buckets(x) for x in node)
    if not isinstance(node, dict):
        return 0
    own = len(node["buckets"]) if isinstance(node.get("buckets"), list) else 0
    return own + sum(_count_buckets(v) for v in node.values())


class FakeQuickwit:
    def __init__(self) -> None:
        self.docs: dict[str, list[dict[str, Any]]] = {
            "deckhead-cowrie": [], "deckhead-decoy": [], "deckhead-suricata": []
        }  # fmt: skip
        self.requests: list[tuple[str, str, Any]] = []
        self.fail_index: str | None = None
        self.not_fast: set[str] = set()
        self.reject_query: Callable[[str], bool] | None = None  # answer 400 the way a parse error does
        self.ready = True
        self.raise_timeout = False
        self.bucket_limit = 65_000  # searcher aggregation_bucket_limit: sub-buckets count (seen on a real 0.9.3)

    def add(self, index: str, *docs: dict[str, Any]) -> None:
        self.docs[index].extend(docs)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def searches(self) -> list[tuple[str, dict[str, Any]]]:
        return [(_SEARCH.match(p).group(1), b) for m, p, b in self.requests if m == "POST" and _SEARCH.match(p)]

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else None
        self.requests.append((request.method, path, body))
        if self.raise_timeout:
            raise httpx.ReadTimeout("slow", request=request)
        if request.method == "GET" and path == "/health/readyz":
            return httpx.Response(200 if self.ready else 503, json=self.ready)
        m = _DESCRIBE.match(path)
        if request.method == "GET" and m:
            return self._describe(m.group(1))
        m = _SEARCH.match(path)
        if request.method == "POST" and m:
            return self._search(m.group(1), body or {})
        return httpx.Response(404, json={"message": "route not found"})

    def _missing(self, index: str) -> httpx.Response | None:
        if index not in self.docs or index == self.fail_index:
            return httpx.Response(404, json={"message": f'could not find indexes matching the IDs `["{index}"]`'})
        return None

    def _describe(self, index: str) -> httpx.Response:
        if (r := self._missing(index)) is not None:
            return r
        ts = [t for d in self.docs[index] if (t := parse_ts(d.get("timestamp"))) is not None]
        return httpx.Response(200, json={
            "index_id": index, "num_published_splits": 1, "size_published_splits": 1024 * len(ts),
            "num_published_docs": len(self.docs[index]), "timestamp_field_name": "timestamp",
            "min_timestamp": int(min(ts)) if ts else None, "max_timestamp": int(max(ts)) if ts else None,
        })  # fmt: skip

    def _search(self, index: str, body: dict[str, Any]) -> httpx.Response:
        if (r := self._missing(index)) is not None:
            return r
        try:
            if self.reject_query is not None and self.reject_query(body.get("query", "*")):
                raise QueryError(body.get("query"))
            match = compile_query(body.get("query", "*"), TOKENIZED.get(index, set()))
        except QueryError:
            return httpx.Response(400, json={"message": f"failed to parse query: `{body.get('query')}`"})
        lo, hi = body.get("start_timestamp"), body.get("end_timestamp")
        docs = []
        for d in self.docs[index]:
            t = parse_ts(d.get("timestamp"))
            if t is None or (lo is not None and t < lo) or (hi is not None and t >= hi):
                continue
            if match(d):
                docs.append(d)
        for spec in (body.get("aggs") or {}).values():
            for kind in ("terms", "cardinality", "max"):
                if kind in spec and spec[kind]["field"] in self.not_fast:
                    return httpx.Response(400, json={"message": f"field `{spec[kind]['field']}` is not a fast field"})
        asc = str(body.get("sort_by", "timestamp")).startswith("-")
        docs.sort(key=lambda d: parse_ts(d["timestamp"]), reverse=not asc)
        off, n = body.get("start_offset", 0), body.get("max_hits", 20)
        out: dict[str, Any] = {
            "num_hits": len(docs), "hits": json.loads(json.dumps(docs[off : off + n])),
            "elapsed_time_micros": 1234, "errors": [],
        }  # fmt: skip
        if body.get("aggs"):
            out["aggregations"] = {name: _agg(spec, docs) for name, spec in body["aggs"].items()}
            n = _count_buckets(out["aggregations"])
            if n > self.bucket_limit:
                return httpx.Response(500, json={"message": "internal error: `tantivy error: Aborting aggregation because bucket "
                                                            f"limit was exceeded. Limit: {self.bucket_limit}, Current: {n}`"})  # fmt: skip
        return httpx.Response(200, json=out)
