"""Evidence-backed Asset Graph builder (ARTEX-inspired attack-surface & lineage model)."""

from __future__ import annotations

from collections import Counter
from typing import Any, Optional
from urllib.parse import urlparse


def _node_id(kind: str, label: str) -> str:
    return f"{kind}:{label}"


def build_asset_graph(
    *,
    run: dict[str, Any],
    pages: list[dict[str, Any]],
    txs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Builds a directed asset & evidence graph linking hosts, routes, APIs, forms, scripts, and findings."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(kind: str, label: str, **meta: Any) -> str:
        nid = _node_id(kind, label)
        if nid not in nodes:
            nodes[nid] = {"id": nid, "type": kind, "label": label, "meta": {k: v for k, v in meta.items() if v not in (None, "", [], {})}}
        return nid

    def add_edge(src: str, rel: str, dst: str) -> None:
        key = (src, rel, dst)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": src, "relation": rel, "target": dst})

    target_url = str(run.get("target_url") or "")
    target_parsed = urlparse(target_url)
    root_host = target_parsed.netloc or target_parsed.hostname or target_url
    host_node = add_node("host", root_host, target_url=target_url, mode=run.get("mode"))

    # DNS records from safe recon
    recon = (run.get("stats") or {}).get("recon") or {}
    for ip in recon.get("dns_ips") or []:
        ip_node = add_node("dns_ip", str(ip))
        add_edge(host_node, "resolves_to", ip_node)

    # Pages, forms, external scripts, WebSockets
    for p in pages:
        purl = str(p.get("url") or "")
        if not purl:
            continue
        p_node = add_node("page", purl, title=p.get("title") or "")
        add_edge(host_node, "serves", p_node)

        for form in p.get("forms") or []:
            method = str(form.get("method") or "GET").upper()
            action = str(form.get("action") or purl)
            f_label = f"{method} {action}"
            fields = [str(i.get("name") or i.get("id") or "") for i in (form.get("inputs") or []) if (i.get("name") or i.get("id"))]
            f_node = add_node("form", f_label, fields=fields)
            add_edge(p_node, "exposes_form", f_node)

        extra = p.get("extra_meta") or {}
        for script in extra.get("external_scripts") or []:
            src = str(script.get("src") or "")
            if src:
                s_host = urlparse(src).netloc or src
                s_node = add_node("external_script", s_host, has_sri=bool(script.get("integrity")))
                add_edge(p_node, "loads_script", s_node)

        for ws in extra.get("ws_references") or []:
            ws_node = add_node("websocket", str(ws))
            add_edge(p_node, "connects_ws", ws_node)

    # Captured HTTP APIs & transactions (lightweight summary nodes)
    tx_nodes: dict[int, str] = {}
    for tx in txs:
        tx_id = int(tx["id"])
        url = str(tx.get("url") or "")
        method = str(tx.get("method") or "GET").upper()
        ctype = str(tx.get("content_type") or "").lower()
        status = tx.get("status_code")
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme else url
        if "json" in ctype or "/api/" in parsed.path.lower() or "graphql" in parsed.path.lower():
            api_node = add_node("api", f"{method} {base}", status=status, content_type=ctype)
            add_edge(host_node, "exposes_api", api_node)
        tx_label = f"TX#{tx_id} {method} {parsed.path or '/'}"
        tx_nodes[tx_id] = add_node("http_tx", tx_label, status=status, url=base, content_type=ctype)

    # Findings linked to affected endpoint + captured HTTP evidence
    for f in findings:
        fid = str(f.get("id") or "")
        ep = str(f.get("endpoint") or target_url)
        sev = str(f.get("severity") or "info").lower()
        f_node = add_node(
            "finding",
            f"{fid}: {f.get('title', '')}",
            finding_id=fid,
            severity=sev,
            confidence=f.get("confidence"),
            cwe=f.get("cwe"),
            source=f.get("source"),
        )
        ep_host = urlparse(ep).netloc
        if ep.startswith(("http://", "https://")) and _node_id("page", ep) in nodes:
            add_edge(_node_id("page", ep), "has_finding", f_node)
        elif ep.startswith("file://"):
            wb_node = add_node("source_file", ep.removeprefix("file://"))
            add_edge(wb_node, "has_finding", f_node)
        elif ep_host and _node_id("host", ep_host) in nodes:
            add_edge(_node_id("host", ep_host), "has_finding", f_node)
        else:
            add_edge(host_node, "has_finding", f_node)

        for tx_id in f.get("evidence_tx_ids") or []:
            tx_nid = tx_nodes.get(int(tx_id))
            if tx_nid:
                add_edge(f_node, "evidenced_by", tx_nid)

    type_counts = dict(Counter(n["type"] for n in nodes.values()))
    return {
        "run_id": run.get("id"),
        "target_url": target_url,
        "stats": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "node_counts": type_counts,
        },
        "nodes": list(nodes.values()),
        "edges": edges,
    }
