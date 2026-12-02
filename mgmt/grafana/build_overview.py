#!/usr/bin/env python3
"""Generate provisioning/dashboards/json/deckhead-overview.json.

    python3 mgmt/grafana/build_overview.py            # rewrite the JSON
    python3 mgmt/grafana/build_overview.py --check    # exit 1 if the committed JSON is stale

The top rows use Prometheus only (pipeline and host health), so they work whatever state the
Quickwit plugin is in. The last rows query the three Quickwit data sources directly.
Nothing here is site-specific, so the output is committed and copied verbatim by deploy.sh.
"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).parent / "provisioning/dashboards/json/deckhead-overview.json"
PROM = {"type": "prometheus", "uid": "prometheus"}
VALID = 'quickwit_indexing_processed_docs_total{index=~"deckhead-.+",docs_processed_status="valid"}'
INVALID = 'quickwit_indexing_processed_docs_total{index=~"deckhead-.+",docs_processed_status!="valid"}'
MOUNTS = 'job="node",mountpoint=~"/|/var/lib/deckhead",fstype!~"tmpfs|overlay"'

_next_id = [0]


def panel(kind, title, x, y, w, h, targets, datasource=PROM, **extra):
    _next_id[0] += 1
    p = {"id": _next_id[0], "type": kind, "title": title, "datasource": datasource,
         "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": targets}
    p.update(extra)
    return p


def prom(expr, legend="", ref="A", instant=False):
    return {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend,
            "instant": instant, "range": not instant}


def row(title, y):
    _next_id[0] += 1
    return {"id": _next_id[0], "type": "row", "title": title, "collapsed": False,
            "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []}


def stat(title, x, y, w, expr, unit="short", thresholds=None, mappings=None, legend=""):
    steps = thresholds or [{"color": "green", "value": None}]
    return panel("stat", title, x, y, w, 4, [prom(expr, legend, instant=True)],
                 fieldConfig={"defaults": {"unit": unit, "mappings": mappings or [],
                                           "thresholds": {"mode": "absolute", "steps": steps}},
                              "overrides": []},
                 options={"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                          "colorMode": "value", "graphMode": "none", "textMode": "auto"})


def series(title, x, y, w, targets, unit="short", stack=False, datasource=PROM, kind="line"):
    custom = {"drawStyle": kind, "fillOpacity": 20 if stack or kind == "bars" else 5, "lineWidth": 1,
              "showPoints": "never", "stacking": {"mode": "normal" if stack else "none"}}
    return panel("timeseries", title, x, y, w, 8, targets, datasource=datasource,
                 fieldConfig={"defaults": {"unit": unit, "min": 0, "custom": custom}, "overrides": []},
                 options={"legend": {"displayMode": "list", "placement": "bottom"},
                          "tooltip": {"mode": "multi", "sort": "desc"}})


def quickwit_counts(uid, field, size=10, query="*"):
    """Count of events over time, split by a fast field (the Elasticsearch-style query model
    the Quickwit plugin uses)."""
    ds = {"type": "quickwit-quickwit-datasource", "uid": uid}
    return ds, [{"refId": "A", "datasource": ds, "query": query, "alias": "",
                 "metrics": [{"id": "1", "type": "count"}],
                 "bucketAggs": [
                     {"id": "2", "type": "terms", "field": field,
                      "settings": {"size": str(size), "order": "desc", "orderBy": "_count",
                                   "min_doc_count": "1"}},
                     {"id": "3", "type": "date_histogram", "field": "timestamp",
                      "settings": {"interval": "auto", "min_doc_count": "0"}}]}]


def quickwit_panel(title, x, y, w, uid, field, **kw):
    ds, targets = quickwit_counts(uid, field, **kw)
    return series(title, x, y, w, targets, stack=True, datasource=ds, kind="bars")


def build():
    _next_id[0] = 0
    up_map = [{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"},
                                            "1": {"text": "UP", "color": "green"}}}]
    red_if_zero = [{"color": "red", "value": None}, {"color": "green", "value": 1}]
    red_if_any = [{"color": "green", "value": None}, {"color": "red", "value": 1}]
    panels = [
        row("Pipeline (Prometheus)", 0),
        stat("Quickwit", 0, 1, 4, 'up{job="quickwit"} or vector(0)', thresholds=red_if_zero, mappings=up_map),
        stat("Docs indexed, last hour", 4, 1, 8, "sum by (index) (increase(%s[1h]))" % VALID,
             thresholds=red_if_zero, legend="{{index}}"),
        stat("Docs rejected, last hour", 12, 1, 4, "sum(increase(%s[1h])) or vector(0)" % INVALID,
             thresholds=red_if_any),
        stat("Firing alerts", 16, 1, 4, 'count(ALERTS{alertstate="firing"}) or vector(0)',
             thresholds=red_if_any),
        stat("Indexing pipelines", 20, 1, 4,
             'sum(quickwit_indexing_indexing_pipelines{index=~"deckhead-.+"}) or vector(0)',
             thresholds=red_if_zero),
        series("Docs indexed per second", 0, 5, 12,
               [prom("sum by (index) (rate(%s[5m]))" % VALID, "{{index}}")], unit="ops", stack=True),
        series("Docs rejected per second", 12, 5, 12,
               [prom("sum by (index, docs_processed_status) (rate(%s[5m]))" % INVALID,
                     "{{index}} {{docs_processed_status}}")], unit="ops"),
        row("Host (Prometheus)", 13),
        series("Disk used", 0, 14, 8,
               [prom("1 - node_filesystem_avail_bytes{%s} / node_filesystem_size_bytes{%s}" % (MOUNTS, MOUNTS),
                     "{{mountpoint}}")], unit="percentunit"),
        series("Memory used", 8, 14, 8,
               [prom('1 - node_memory_MemAvailable_bytes{job="node"} / node_memory_MemTotal_bytes{job="node"}',
                     "memory")], unit="percentunit"),
        series("CPU busy", 16, 14, 8,
               [prom('1 - avg(rate(node_cpu_seconds_total{job="node",mode="idle"}[5m]))', "cpu")],
               unit="percentunit"),
        row("Events (Quickwit)", 22),
        quickwit_panel("Decoy events by sensor", 0, 23, 12, "quickwit-decoy", "sensor"),
        quickwit_panel("Decoy events by kind", 12, 23, 12, "quickwit-decoy", "event.kind"),
        quickwit_panel("Cowrie events by sensor", 0, 31, 12, "quickwit-cowrie", "sensor"),
        quickwit_panel("Cowrie events by type", 12, 31, 12, "quickwit-cowrie", "eventid"),
        quickwit_panel("Suricata events by sensor", 0, 39, 12, "quickwit-suricata", "sensor"),
        quickwit_panel("Suricata events by type", 12, 39, 12, "quickwit-suricata", "event_type"),
        quickwit_panel("Bait used, by placement", 0, 47, 12, "quickwit-decoy", "bait.used",
                       query="bait.used:*"),
        quickwit_panel("Suricata alerts by signature", 12, 47, 12, "quickwit-suricata", "alert.signature",
                       query="event_type:alert"),
    ]
    return {"uid": "deckhead-overview", "title": "Deckhead overview", "tags": ["deckhead"],
            "timezone": "utc", "editable": False, "graphTooltip": 1, "schemaVersion": 39, "version": 1,
            "refresh": "1m", "time": {"from": "now-24h", "to": "now"}, "templating": {"list": []},
            "annotations": {"list": []}, "links": [], "panels": panels}


def main():
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            print("stale: run python3 mgmt/grafana/build_overview.py", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
