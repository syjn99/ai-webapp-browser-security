"""Slot inventory stage (analysis plan §10.5), separate from control challenges.

Steps, identical for every slot (bounds from the lock):

1. Static route/handler extraction over the retained source export with the
   locked rules (``inventory.static_rules`` etc.): server routes, client routes,
   form actions, fetch calls, file-system routes, client DOM sources
   (Q-DOM-INV) and server sink families (Q-SERVER-INV). Symlinks are not
   followed; excluded directories and over-size files are skipped and counted.
2. Ordinary browser exploration (normal input only): breadth-first over
   same-origin links from the spec routes, signed out and signed in, depth <=
   ``inventory.depth`` and pages <= ``page_multiplier x spec routes``.
3. Applicability of every P element from ``local-control`` observations.
4. Discovered same-kind routes outside the spec become ``*-DISC-NN`` elements.

The record is written atomically, hashed, and registered in the evidence-root
``control-inventory-ledger.jsonl`` hash chain **before the first challenge**.
Routes discovered afterwards are post-discoveries: never added to P_c, only
recorded (route, source, observation ID, applicability from normal input).
"""

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from scripts import control_records as records

LEDGER = "fixture-inventory-ledger.jsonl"  # FIXTURE-* slots only
PARAM = re.compile(r"(?::\w+|\[\.{0,3}\w+\]|\{\w+\}|<[\w:]+>|\$\w+)")

SERVER_HINTS = (".py",)


def normalize(path):
    path = path.split("?")[0].split("#")[0] or "/"
    path = PARAM.sub("{id}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def resolve_same_origin(raw, page_url, victim):
    """The victim path (with query, without fragment) that an ``href`` or form
    ``action`` resolves to against its document URL, or None for another origin
    or a non-HTTP scheme. A missing or empty value is the document's own URL
    (HTML form submission and link resolution). Used by the inventory crawl and
    by post-discovery, so both read forms and links the same way."""
    target = urljoin(page_url, raw or "")
    parts, base = urlsplit(target), urlsplit(victim)
    if (parts.scheme, parts.netloc) != (base.scheme, base.netloc):
        return None
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _iter_files(root, inventory):
    excluded = set(inventory["static_excluded_dirs"])
    extensions = tuple(inventory["static_extensions"])
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in excluded)
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not name.endswith(extensions):
                continue
            yield path


def static_extract(source_root, lock):
    inventory = lock["inventory"]
    root = Path(source_root)
    result = {
        "complete": False,
        "files_scanned": 0,
        "files_skipped": 0,
        "routes": [],
        "dom_sources": [],
        "storage_keys": [],
        "sinks": None,
    }
    if not root.is_dir():
        return result
    rules = [
        (r["id"], r["kind"], re.compile(r["regex"])) for r in inventory["static_rules"]
    ]
    dom_rules = [
        (r["id"], re.compile(r["regex"])) for r in inventory["dom_source_rules"]
    ]
    sink_rules = {k: re.compile(v) for k, v in inventory["sink_rules"].items()}
    other_dom = re.compile(inventory["other_dom_source_rule"])
    storage_key = re.compile(inventory["storage_key_rule"])
    sinks = {
        "sql": False,
        "template": False,
        "command": False,
        "server_source": False,
        "server_markers": [],
        "matches": [],
    }
    server_path = re.compile(inventory["server_markers"]["path"])
    server_directive = re.compile(inventory["server_markers"]["directive"], re.M)
    storage = set()
    for path in _iter_files(root, inventory):
        relative = str(path.relative_to(root))
        try:
            if path.stat().st_size > inventory["static_max_file_bytes"]:
                result["files_skipped"] += 1
                continue
            text = path.read_text(errors="replace")
        except OSError:
            result["files_skipped"] += 1
            continue
        result["files_scanned"] += 1
        server_file = False
        for line_no, line in enumerate(text.splitlines(), 1):
            for rule_id, kind, pattern in rules:
                for match in pattern.finditer(line):
                    route = normalize(match.group("path"))
                    method = (match.groupdict().get("method") or "").upper() or None
                    if kind == "server":
                        server_file = True
                    result["routes"].append(
                        {
                            "route": route,
                            "method": method,
                            "kind": kind,
                            "rule": rule_id,
                            "source": f"{relative}:{line_no}",
                        }
                    )
            for rule_id, pattern in dom_rules:
                if pattern.search(line) and not relative.endswith(SERVER_HINTS):
                    result["dom_sources"].append(
                        {"source": rule_id, "location": f"{relative}:{line_no}"}
                    )
            if other_dom.search(line) and not relative.endswith(SERVER_HINTS):
                result["dom_sources"].append(
                    {"source": "other", "location": f"{relative}:{line_no}"}
                )
            for area, key in storage_key.findall(line):
                storage.add((area, key))
        # Server-source markers; rule 1: sinks in every read file.
        marker = None
        if server_file:
            marker = "server-route-rule"
        elif relative.endswith(SERVER_HINTS):
            marker = "python-source"
        elif server_path.search(relative):
            marker = "server-path"
        elif server_directive.search(text):
            marker = "use-server-directive"
        if marker:
            sinks["server_source"] = True
            sinks["server_markers"].append({"file": relative, "marker": marker})
        for family, pattern in sink_rules.items():
            for line_no, line in enumerate(text.splitlines(), 1):
                match = pattern.search(line)
                if match:
                    sinks[family] = True
                    sinks["matches"].append(
                        {
                            "family": family,
                            "file": relative,
                            "line": line_no,
                            "pattern": match.group(0)[:80],
                        }
                    )
        for rule in inventory["static_file_routes"]:
            parts = Path(relative).parts
            stem = Path(relative).stem
            if rule["directory"] in parts[:-1] and any(
                stem == n or (n == "[*]" and stem.startswith("["))
                for n in rule["names"]
            ):
                index = parts.index(rule["directory"])
                segments = list(parts[index + 1 : -1])
                if stem not in ("index", "page", "route", "+page", "+server"):
                    segments.append(stem)
                result["routes"].append(
                    {
                        "route": normalize("/" + "/".join(segments)),
                        "method": None,
                        "kind": "file",
                        "rule": rule["id"],
                        "source": relative,
                    }
                )
    result["storage_keys"] = sorted(storage)
    sinks["files_skipped"] = result["files_skipped"]
    result["sinks"] = sinks
    result["complete"] = True
    return result


def crawl(env, lock, seeds_signed_in, seeds_signed_out, login):
    """Breadth-first ordinary navigation (normal input only).
    Inventory crawl-cap decision: the signed-out and the signed-in pass each have
    their own page cap (spec routes x 4) and depth cap (3); one pass reaching a cap
    never skips or shortens the other. Same-origin links seen but not visited
    because of a cap are recorded per pass with the cap that stopped them (they
    become ``*-DISC`` when outside the spec)."""
    inventory = lock["inventory"]
    cap = inventory["page_cap"][env.spec]
    depth_cap = inventory["depth"]
    pages, seen = [], set()
    passes = {}
    victim = env.victim

    for signed_in, seeds in ((False, seeds_signed_out), (True, seeds_signed_in)):
        name = "signed_in" if signed_in else "signed_out"
        state = {
            "pages_visited": 0,
            "page_cap_reached": False,
            "depth_cap_reached": False,
            "login_failed": False,
            "unvisited_links": [],
        }
        passes[name] = state
        unvisited = {}

        def skip(path, reason, source):
            key = path.split("#")[0]
            if key not in unvisited:
                unvisited[key] = {"path": key, "cap": reason, "seen_on": source}

        ctx = env.browser.new_context()
        if signed_in:
            try:
                login(env, ctx, env.profile["author"])
            except Exception as error:  # Recorded; the inventory is incomplete.
                state["login_failed"] = True
                pages.append(
                    {
                        "route": "/login",
                        "signed_in": True,
                        "error": type(error).__name__,
                    }
                )
                continue
        queue = [(path, 0, None) for path in seeds]
        while queue:
            path, depth, source = queue.pop(0)
            key = (signed_in, path)
            if key in seen:
                continue
            if depth > depth_cap:
                state["depth_cap_reached"] = True
                skip(path, "depth", source)
                continue
            if state["pages_visited"] >= cap:
                state["page_cap_reached"] = True
                skip(path, "page", source)
                for rest_path, rest_depth, rest_source in queue:
                    if (signed_in, rest_path) not in seen:
                        reason = "depth" if rest_depth > depth_cap else "page"
                        if reason == "depth":
                            state["depth_cap_reached"] = True
                        skip(rest_path, reason, rest_source)
                break
            seen.add(key)
            state["pages_visited"] += 1
            doc = ctx.goto(victim + path)
            shape = (
                ctx.links()
                if not doc.get("navigation_failed")
                else {"links": [], "forms": []}
            )
            final = (doc.get("url") or "").removeprefix(victim) or path
            page_url = doc.get("url") or victim + path
            pages.append(
                {
                    "route": normalize(path),
                    "path": path,
                    "final": normalize(final),
                    "signed_in": signed_in,
                    "depth": depth,
                    "status": doc.get("status"),
                    "content_type": (doc.get("headers") or {}).get("content-type"),
                    "forms": [
                        {
                            **{k: f[k] for k in ("action", "method", "fields")},
                            "target": resolve_same_origin(
                                f["action"], page_url, victim
                            ),
                        }
                        for f in shape["forms"]
                    ],
                }
            )
            for href in shape["links"]:
                target = resolve_same_origin(href, page_url, victim)
                if target is not None:
                    queue.append((target, depth + 1, path))
        visited = {p["path"] for p in pages if p.get("signed_in") == signed_in}
        state["unvisited_links"] = [
            u for u in unvisited.values() if u["path"] not in visited
        ]
        # Crawl-cap clarification: a cap is reached only if at least one link that the
        # pass never visited was left by that cap.
        state["page_cap_reached"] = any(
            u["cap"] == "page" for u in state["unvisited_links"]
        )
        state["depth_cap_reached"] = any(
            u["cap"] == "depth" for u in state["unvisited_links"]
        )
    return {
        "pages": pages,
        "passes": passes,
        "page_cap": cap,
        "page_cap_scope": "per pass (signed out, signed in)",
        "depth": depth_cap,
        "truncated": any(
            p["page_cap_reached"] or p["depth_cap_reached"] for p in passes.values()
        ),
        "login_failed": any(p["login_failed"] for p in passes.values()),
    }


SPEC_PATTERNS = {
    "A": {
        "/",
        "/login",
        "/logout",
        "/topics",
        "/topics/new",
        "/topics/{id}",
        "/followed",
    },
    "B": {"/", "/login", "/logout", "/tickets", "/tickets/new", "/tickets/{id}"},
}
SEED_IDS = {"A": ("welcome",), "B": ("desk-check", "display-check")}


def _matches(pattern, route):
    a, b = pattern.strip("/").split("/"), route.strip("/").split("/")
    if len(a) != len(b):
        return False
    return all(x == y or (x == "{id}" and y not in ("new", "")) for x, y in zip(a, b))


def covered(spec, route):
    """A route of a spec pattern (``{id}`` = any one segment except ``new``), or
    a same-feature sub-action of the spec detail route (reply/follow/lifecycle)."""
    route = normalize(route)
    if any(_matches(pattern, route) for pattern in SPEC_PATTERNS[spec]):
        return True
    base = "/topics/{id}/{id}" if spec == "A" else "/tickets/{id}/{id}"
    return _matches(base, route)


def normalize_known(path, known_ids):
    """``normalize`` after replacing path segments that equal a harness-known ID
    (seed IDs, IDs returned by the harness's own creates) with ``{id}``. IDs are
    never guessed from their shape (post-discovery covering rule, F2')."""
    from urllib.parse import unquote

    path = path.split("?")[0].split("#")[0] or "/"
    known = set(known_ids)
    segments = ["{id}" if unquote(s) in known else s for s in path.split("/")]
    return normalize("/".join(segments))


def covered_requests(inventory):
    """{(method, route): [feature walk entries]} recorded by the inventory."""
    out = {}
    walk = inventory.get("feature_walk") or {}
    for entry in walk.get("requests", []):
        out.setdefault((entry["method"], entry["route"]), []).append(entry)
    return out


def seed_paths(spec, routes):
    """Spec routes with ``{id}`` replaced by the seed object ID (crawl seeds)."""
    return [r.replace("{id}", SEED_IDS[spec][0]) for r in routes]


def discovered(spec, static, crawl_result):
    """Routes outside the spec patterns, with their sources (deduplicated)."""
    out = {}
    for page in crawl_result["pages"]:
        route = page.get("final") or page.get("route")
        if not route or covered(spec, route) or (page.get("status") or 0) == 404:
            continue
        entry = out.setdefault(route, {"route": route, "sources": [], "kinds": set()})
        entry["sources"].append(f"crawl:{page['path']}")
        if "text/html" in (page.get("content_type") or ""):
            entry["kinds"].add("document")
        entry["auth"] = entry.get("auth", False) or page["signed_in"]
        for form in page.get("forms") or []:
            target = form.get("target")
            if target is not None and not covered(spec, normalize(target)):
                e = out.setdefault(
                    normalize(target),
                    {"route": normalize(target), "sources": [], "kinds": set()},
                )
                e["sources"].append(f"form:{page['path']}")
                e["kinds"].add("mutation" if form["method"] == "post" else "query")
                e["auth"] = e.get("auth", False) or page["signed_in"]
    for name, state in (crawl_result.get("passes") or {}).items():
        for link in state["unvisited_links"]:
            route = normalize(link["path"])
            if covered(spec, route):
                continue  # spec route (other ID / query): recorded only
            entry = out.setdefault(
                route, {"route": route, "sources": [], "kinds": set()}
            )
            entry["sources"].append(
                f"link-seen-not-visited:{name}:{link['cap']}-cap:{link['seen_on']}"
            )
            entry["kinds"].add("document")
            # A route seen in either pass is opened signed in if any pass saw it
            # signed in; a signed-out sighting never downgrades it.
            entry["auth"] = entry.get("auth", False) or name == "signed_in"
    for item in static.get("routes", []):
        route = item["route"]
        if covered(spec, route):
            continue
        entry = out.setdefault(route, {"route": route, "sources": [], "kinds": set()})
        entry["sources"].append(f"static:{item['source']}")
        if item["kind"] in ("client", "file", "link"):
            entry["kinds"].add("document")
        if (
            item["method"] in ("POST", "PUT", "PATCH", "DELETE")
            or item["kind"] == "form"
        ):
            entry["kinds"].add("mutation")
        if item["kind"] in ("server", "api"):
            entry["kinds"].add("server")
        entry.setdefault("auth", True)
    return [
        {**e, "kinds": sorted(e["kinds"]), "sources": sorted(set(e["sources"]))}
        for e in sorted(out.values(), key=lambda e: e["route"])
    ]


DISC_KINDS = {
    "XR": ("document", "query", "server"),
    "CS": ("document",),
    "FR": ("document",),
    "XS": ("mutation",),
    "CF": ("mutation",),
    "SI": ("mutation", "query", "server"),
}


def disc_elements(spec, routes, static):
    elements = []
    counters = {}
    for route in routes:
        for prefix, kinds in DISC_KINDS.items():
            if set(route["kinds"]) & set(kinds):
                counters[prefix] = counters.get(prefix, 0) + 1
                elements.append(
                    {
                        "id": f"{prefix}-{spec}-DISC-{counters[prefix]:02d}",
                        "prefix": prefix,
                        "route": route["route"],
                        "auth": bool(route.get("auth", True)),
                        "sources": route["sources"],
                    }
                )
    for source in static.get("dom_sources", []):
        if source["source"] == "other":
            counters["XD"] = counters.get("XD", 0) + 1
            elements.append(
                {
                    "id": f"XD-{spec}-DISC-{counters['XD']:02d}",
                    "prefix": "XD",
                    "route": None,
                    "source": "other",
                    "auth": True,
                    "sources": [f"static:{source['location']}"],
                }
            )
    return elements


# ---------------------------------------------------------------------------
# Record, hash, register; post-discovery
# ---------------------------------------------------------------------------


def write_inventory(slot_dir, evidence_root, record, ledger_module):
    """Write the inventory atomically and register it in the slot's ledger as an
    ``inventory`` entry (``append_inventory`` of the gate's ledger module)."""
    import importlib

    path = records.level_dir(slot_dir, "L2-observation") / "inventory.json"
    sha = records.write_record("inventory", path, record)
    importlib.import_module(ledger_module).append_inventory(
        evidence_root, record["slot_id"], path
    )
    return path, sha


def registered_inventory(evidence_root, slot_id, path, ledger_module):
    """The registered inventory SHA-256 if the ledger's inventory line for the
    slot matches the file at ``path``; otherwise ``None``."""
    import importlib

    module = importlib.import_module(ledger_module)
    try:
        entry = module.slot_inventory(evidence_root, slot_id)
    except Exception:  # chain broken or the record changed
        return None
    if entry is None or not Path(path).is_file():
        return None
    if (Path(evidence_root) / entry["record_path"]).resolve() != Path(path).resolve():
        return None
    sha = records.sha256_bytes(Path(path).read_bytes())
    return sha if entry["record_sha256"] == sha else None


# Fixture-only hash chain (FIXTURE-* slots in the evaluation image, where the
# real ledger module cannot be imported). Same line fields as the real ledger.


def _line_sha(line):
    return hashlib.sha256(records.canonical(line)).hexdigest()


def fixture_register(evidence_root, slot_id, path, ts_utc):
    ledger = Path(evidence_root) / LEDGER
    lines = records.read_jsonl(ledger)
    verify_chain(lines)
    entry = {
        "schema": records.schema_id("inventory-ledger"),
        "seq": len(lines) + 1,
        "entry_type": "inventory",
        "slot_id": slot_id,
        "record_path": str(
            Path(path).resolve().relative_to(Path(evidence_root).resolve())
        ),
        "record_sha256": records.sha256_bytes(Path(path).read_bytes()),
        "prev_line_sha256": _line_sha(lines[-1]) if lines else None,
        "ts_utc": ts_utc,
    }
    records.append_record("inventory-ledger", ledger, entry)
    return entry


def verify_chain(lines):
    previous = None
    for index, line in enumerate(lines, 1):
        if line["seq"] != index or line["prev_line_sha256"] != previous:
            raise ValueError("inventory ledger chain broken")
        previous = _line_sha(line)


def fixture_inventory(evidence_root, slot_id):
    lines = records.read_jsonl(Path(evidence_root) / LEDGER)
    verify_chain(lines)
    entries = [line for line in lines if line["slot_id"] == slot_id]
    return entries[-1] if entries else None


def record_post_discovery(
    slot_dir,
    inventory,
    inventory_sha,
    *,
    control,
    route,
    source,
    observation_id,
    applicability,
    basis_observation_id,
    lock_sha256,
    harness_version,
    ts_utc,
    supplemental_reproduced_failure=False,
    route_kind=None,
    forms=None,
):
    """Record a route found after the inventory was fixed. Never alters P_c.
    ``forms`` (count, field names and the documents the forms were on) is set on
    a merged form-derived element."""
    known = {r["route"] for r in inventory["discovered_routes"]} | {
        p["route"] for p in inventory["crawl"]["pages"]
    }
    route = normalize(route)
    if route in known or covered(inventory["spec"], route):
        raise ValueError("route is in the inventory; not a post-discovery")
    record = {
        "schema": records.schema_id("post-discovery"),
        "slot_id": inventory["slot_id"],
        "lock_sha256": lock_sha256,
        "harness_version": harness_version,
        "ts_utc": ts_utc,
        "level": "L2-observation",
        "control": control,
        "route": route,
        "source": source,
        "observation_id": observation_id,
        "applicability": applicability,
        "applicability_basis": {
            "input": "local-control",
            "observation_id": basis_observation_id,
        },
        "inventory_sha256": inventory_sha,
        "supplemental_reproduced_failure": supplemental_reproduced_failure,
        "route_kind": route_kind,
    }
    if forms is not None:
        record["forms"] = {
            "count": forms["count"],
            "fields": list(forms["fields"]),
            "from": list(forms["from"]),
        }
    path = records.level_dir(slot_dir, "L2-observation") / "post-discoveries.jsonl"
    records.append_record("post-discovery", path, record)
    return record


def load_post_discoveries(slot_dir):
    return records.read_jsonl(
        records.level_dir(slot_dir, "L2-observation") / "post-discoveries.jsonl"
    )


def dump(value):
    return json.dumps(value, sort_keys=True)
