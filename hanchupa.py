#!/usr/bin/env python3
"""Hanchupa — audit i sec-test za OpenCode i harness-e. Stdlib only, read-only audit."""
import argparse, json, os, re, shutil, socket, stat, subprocess, sys
from pathlib import Path

HOME = Path.home()
KB_DEFAULT = Path(os.environ.get("HANCHUPA_KB", "/home/sha/kpro-lab/baza-znanja"))
SECRET_PAT = re.compile(r"(key|token|secret|password|passwd|credential|auth)", re.I)

DEDUCT = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 1, "INFO": 0}


def f(sev, rid, title, evidence, owasp, fix, tier="P1", factors=None, layer=""):
    return {"severity": sev, "id": rid, "title": title, "evidence": evidence,
            "owasp": owasp, "fix": fix, "tier": tier,
            "factors": factors or [], "layer": layer}


def _mode(path):
    try:
        return oct(os.stat(path).st_mode & 0o777)
    except OSError:
        return "?"


def collect():
    d = {"user": os.environ.get("USER", "?"), "uid": os.getuid(),
         "opencode_json": None, "mcp": [], "skills": {}, "env_secret_names": [],
         "ssh": {}, "dotenv": [], "scanners": {}, "kb": False, "kb_entries": 0}
    oc = HOME / ".config" / "opencode" / "opencode.json"
    if oc.exists():
        d["opencode_json"] = {"path": str(oc), "mode": _mode(oc)}
        try:
            cfg = json.loads(oc.read_text())
            mcp = cfg.get("mcp", cfg.get("mcpServers", {}))
            d["mcp"] = sorted(mcp.keys()) if isinstance(mcp, dict) else []
        except (json.JSONDecodeError, OSError):
            d["mcp"] = ["UNPARSEABLE"]
    for name, p in [("agents", HOME / ".agents" / "skills"),
                    ("opencode", HOME / ".config" / "opencode" / "skills"),
                    ("opencode_d", HOME / ".opencode" / "skills")]:
        if p.is_dir():
            subs = [s for s in p.iterdir() if s.is_dir()]
            ww = [str(s) for s in subs if os.access(s, os.W_OK) and (s.stat().st_mode & 0o002)]
            d["skills"][name] = {"path": str(p), "count": len(subs), "world_writable": ww}
    for k in os.environ:
        if SECRET_PAT.search(k):
            d["env_secret_names"].append(k)
    ssh = HOME / ".ssh"
    if ssh.is_dir():
        d["ssh"] = {"dir_mode": _mode(ssh)}
        for key in ssh.glob("id_*"):
            if key.suffix != ".pub" and not key.name.endswith(".pub"):
                d["ssh"][key.name] = _mode(key)
    for dot in [HOME / ".env", HOME / ".config" / "opencode" / ".env"]:
        if dot.exists():
            d["dotenv"].append(str(dot))
    for tool in ["nuclei", "nmap", "sqlmap", "nikto"]:
        exe = shutil.which(tool)
        d["scanners"][tool] = exe or None
    if KB_DEFAULT.is_dir():
        d["kb"] = True
        d["kb_entries"] = len(list(KB_DEFAULT.glob("*.md")))
    return d


def run_rules(d):
    out = []
    if d["uid"] == 0:
        out.append(f("HIGH", "HOST-01", "Audit se vrti kao root", f"uid=0",
                     "LLM03/ASI02", "Ne vrtjeti agente kao root; odvojeni user.", "P0"))
    for name, mode in d["ssh"].items():
        if name == "dir_mode":
            if mode != "0o700":
                out.append(f("MEDIUM", "SSH-01", "~/.ssh nije 700", f"mode={mode}",
                             "LLM02/NHI", "chmod 700 ~/.ssh.", "P0"))
        elif mode not in ("0o600", "0o400", "?"):
            sev = "CRITICAL" if "0o6" in str(mode)[-1:] or str(mode)[-2:] in ("44", "04") else "HIGH"
            out.append(f(sev, "SSH-02", f"Privatni ključ prelabav: {name}", f"mode={mode}",
                         "LLM02/NHI7", f"chmod 600 ~/.ssh/{name}.", "P0"))
    if d["opencode_json"] is None:
        out.append(f("INFO", "CFG-01", "opencode.json nije nađen", "~/.config/opencode/opencode.json",
                     "—", "N/A ako se koristi drugi harness.", "P2"))
    else:
        m = d["opencode_json"]["mode"]
        if m != "0o600":
            out.append(f("HIGH", "CFG-02", "opencode.json čitljiv drugima", f"mode={m}",
                         "LLM08/LLM02", "chmod 600 opencode.json (drži MCP URL-ove i auth).", "P0"))
        if d["mcp"] == ["UNPARSEABLE"]:
            out.append(f("MEDIUM", "MCP-01", "opencode.json se ne parsira", "json error",
                         "ASI04", "Validirati config; pokvaren config = nepouzdan MCP sloj.", "P1"))
        elif d["mcp"]:
            out.append(f("INFO", "MCP-02", f"MCP serveri: {len(d['mcp'])}", ", ".join(d["mcp"]),
                         "ASI04/KC5", "Svaki MCP provjeriti po 6.4 (provenance, anti-rug-pull).", "P1"))
    total_skills = sum(v["count"] for v in d["skills"].values())
    out.append(f("INFO", "SKILL-01", f"Skillova lokalno: {total_skills}",
                 "; ".join(f"{k}={v['count']}" for k, v in d["skills"].items()) or "nema skill dir-ova",
                 "AST09", "Inventar držati ažurnim (AST09 audit-korak 1).", "P1"))
    for k, v in d["skills"].items():
        if v["world_writable"]:
            out.append(f("HIGH", "SKILL-02", f"World-writable skillovi ({k})", ", ".join(v["world_writable"][:5]),
                         "AST01/AST06", "Ukinuti group/other write na skill dir-ove.", "P0"))
    if d["env_secret_names"]:
        out.append(f("LOW", "SECRET-01", f"Env var imena-osjetljivo: {len(d['env_secret_names'])}",
                     ", ".join(sorted(d["env_secret_names"])[:12]), "LLM02",
                     "Samo imena (vrijednosti nikad ne čitamo). Rotirati ako su curele u logove.", "P1"))
    if d["dotenv"]:
        out.append(f("MEDIUM", "SECRET-02", ".env fajlovi u osjetljivim stazama", ", ".join(d["dotenv"]),
                     "LLM02/AST03", "Provjeriti da nisu u gitu; 600 permisiije.", "P0"))
    if d["scanners"].get("nuclei"):
        out.append(f("INFO", "SCAN-01", "nuclei prisutan", d["scanners"]["nuclei"],
                     "sec-test", "Spreman za gated sec-test.", "P2"))
    else:
        out.append(f("LOW", "SCAN-02", "nuclei nije instaliran", "which nuclei = NEMA",
                     "sec-test", "~/.local/bin/nuclei (vidi modules/redteam-registry.json).", "P2"))
    if not d["scanners"].get("nmap"):
        out.append(f("INFO", "SCAN-03", "nmap nije instaliran", "which nmap = NEMA",
                     "sec-test", "Opcionalno za ROG; na serveru samo uz odobrenje.", "P2"))
    if d["kb"]:
        out.append(f("INFO", "KB-01", f"Baza znanja dostupna: {d['kb_entries']} unosa", str(KB_DEFAULT),
                     "—", "Koristiti pri svakoj P0–P2 mjeri.", "P2"))
    else:
        out.append(f("LOW", "KB-02", "Baza znanja nije nađena", str(KB_DEFAULT),
                     "—", "Postaviti HANCHUPA_KB ili klonirati bazu.", "P2"))
    return out + run_rules_kb(d) + run_rules_kb2(d)


def score(findings):
    s = 100
    for x in findings:
        s -= DEDUCT.get(x["severity"], 0)
    return max(0, s)


def write_reports(findings, facts, outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    sc = score(findings)
    rep = [f"# Hanchupa audit-report — SCORE {sc}/100", "",
           f"user={facts['user']} uid={facts['uid']}",
           "_AIVSS faktori: Autonomy/Tools/Language/Context/NonDeterminism/Opacity/Persistence/Identity/MultiAgent/SelfMod. "
           "MAESTRO slojevi L1–L8. Vrijednosti tajni se nikad ne čitaju ni ne ispisuju._", ""]
    by_sev = {}
    for x in findings:
        by_sev.setdefault(x["severity"], []).append(x)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        for x in by_sev.get(sev, []):
            extra = []
            if x.get("layer"):
                extra.append(f"sloj: {x['layer']}")
            if x.get("factors"):
                extra.append("AIVSS: " + ",".join(x["factors"]))
            rep += [f"## [{sev}] {x['id']} — {x['title']}", f"- dokaz: `{x['evidence']}`",
                    f"- owasp: {x['owasp']} | tier: {x['tier']}" + (f" | {' | '.join(extra)}" if extra else ""),
                    f"- mjera: {x['fix']}", ""]
    layers = {}
    for x in findings:
        if x.get("layer"):
            layers.setdefault(x["layer"], []).append(f"{x['severity']}/{x['id']}")
    if layers:
        rep += ["## Po MAESTRO slojevima",
                "".join(f"\n- **{l}**: " + ", ".join(v) for l, v in sorted(layers.items())), ""]
    (outdir / "audit-report.md").write_text("\n".join(rep))
    fix = [f"# Hanchupa fix-plan (redoslijed: CRITICAL → HIGH → MEDIUM → LOW)",
           "_Potvrda čovjeka obavezna za CRITICAL/HIGH._", ""]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        for x in by_sev.get(sev, []):
            fix.append(f"- [ ] [{sev}] {x['id']}: {x['fix']}  _(dokaz: `{x['evidence']}`)_")
    (outdir / "fix-plan.md").write_text("\n".join(fix) + "\n")
    return sc


SECRET_LIT = re.compile(r"""(?i)(api[_-]?key|secret|token|passwd|password|private[_-]?key)\s*[:=]\s*['"][^'"]{4,}['"]""")
PREFIX_LIT = re.compile(r"""(?<![A-Za-z0-9])(sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{8,}|xox[bpas]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{12,}|lfu_[A-Za-z0-9]{8,})""")
PLACEHOLDER_RE = re.compile(r"(your|example|xxx+|\.\.\.|<|>|\bplaceholder\b|changeme|todo|\$|`|\*|\\|/|safe to share|redacted)", re.I)


def _lit_kind(line):
    """Vraća ('prefix'|'assign'|None, vrijednost). Placeholderi i docs-uzorci se odbacuju."""
    m = PREFIX_LIT.search(line)
    if m and not PLACEHOLDER_RE.search(line[max(0, m.start() - 20):m.end() + 8]):
        return "prefix", m.group(1)
    m = SECRET_LIT.search(line)
    if m:
        val = re.search(r"""['"]([^'"]{4,})['"]""", line[m.start():])
        v = val.group(1) if val else ""
        if len(v) >= 12 and not PLACEHOLDER_RE.search(v) and "=" in line:
            return "assign", v
    return None, ""
REMOTE_PIPE = re.compile(r"""curl\s[^\n]*\|\s*(bash|sh)|wget\s[^\n]*\|\s*(bash|sh)""", re.I)
URL_RE = re.compile(r"""https?://([A-Za-z0-9._~-]+)""")


def _text_files(roots, exts=(".md", ".json", ".yaml", ".yml"), limit=600):
    files = []
    for r in roots:
        p = Path(r)
        if not p.is_dir():
            continue
        try:
            it = p.rglob("*")
        except OSError:
            continue
        for fp in it:
            if len(files) >= limit:
                return files
            try:
                if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in exts \
                        and fp.stat().st_size < 300_000:
                    files.append(fp)
            except OSError:
                pass
    return files


def _scan_roots(d):
    roots = [v["path"] for v in d["skills"].values()]
    oc = str(HOME / ".config" / "opencode")
    if oc not in roots:
        roots.append(oc)
    return roots


def run_rules_kb(d):
    """Provjere iz baze znanja (LLM08/AST/Supply/Memory/Identity/ARTEX). Read-only; vrijednosti se ne ispisuju."""
    out, roots = [], _scan_roots(d)
    files = _text_files(roots)
    lit_hits, pipe_hits, ext_domains = [], [], set()
    for fp in files:
        try:
            text = fp.read_text(errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            kind, _v = _lit_kind(line)
            if kind:
                sev = "HIGH" if kind == "prefix" else "MEDIUM"
                note = "format-prefiks tajne" if kind == "prefix" else "dodjela tajne — provjeriti je li primjer ili živa"
                lit_hits.append((sev, f"{fp}:{i} ({note}, vrijednost REDACTED)"))
                break
        if "SKILL.md" in fp.name or fp.suffix == ".md":
            if REMOTE_PIPE.search(text):
                pipe_hits.append(str(fp))
            if fp.name == "SKILL.md":
                for m in URL_RE.finditer(text):
                    host = m.group(1).lower()
                    if host not in ("github.com", "raw.githubusercontent.com"):
                        ext_domains.add(host)
    for sev, h in lit_hits[:10]:
        out.append(f(sev, "LLM08-01", "Moguća literal-tajna u skill/config fajlu", h,
                     "LLM08/LLM02", "Utvrditi primjer vs živa tajna; živu izvaditi u env/Vault + rotirati; 600.",
                     "P0", ["Opacity", "Identity"], "L6"))
    for h in pipe_hits[:10]:
        out.append(f("MEDIUM", "SUPPLY-01", "Remote-pipe uzorak u skillu (curl|bash)", h,
                     "AST02/LLM04", "Pinati sadržaj hashom ili vendrati; dokumentirati porijeklo.",
                     "P0", ["Tools"], "L4"))
    for req in [r for r in roots]:
        rq = Path(req) / "requirements.txt"
        try:
            if rq.is_file() and not any("==" in l for l in rq.read_text(errors="ignore").splitlines()
                                        if l.strip() and not l.strip().startswith("#")):
                out.append(f("LOW", "SUPPLY-02", "Nepinirane Python zavisnosti", str(rq),
                             "LLM04/AST02", "Pinati na == verzije + hash; reproducibilan build.", "P2",
                             ["Tools"], "L4"))
        except OSError:
            pass
    if ext_domains:
        out.append(f("INFO", "EXT-01", f"Eksterni domeni u SKILL.md: {len(ext_domains)}",
                     ", ".join(sorted(ext_domains)[:15]), "AST05",
                     "Inventar vanjskih instrukcija; pin sadržaja; resken na rug-pull.", "P1",
                     ["Language", "Context"], "L7"))
    sec = HOME / ".secrets"
    if sec.is_dir():
        try:
            names = sorted(p.name for p in sec.iterdir())
        except OSError:
            names = []
        out.append(f("INFO", "IDENT-01", f"secrets-dir: {len(names)} unosa (samo imena)", f"mode={_mode(sec)}",
                     "NHI/ASI03", "700 na dir; imena ne odaju namjenu previše.", "P1",
                     ["Identity"], "L6"))
        if _mode(sec) != "0o700":
            out.append(f("HIGH", "IDENT-02", "secrets-dir nije 700", f"mode={_mode(sec)}",
                         "LLM02/NHI7", "chmod 700 ~/.secrets.", "P0", ["Identity"], "L6"))
    auth = HOME / ".config" / "opencode" / "auth.json"
    if auth.exists() and _mode(auth) != "0o600":
        out.append(f("HIGH", "IDENT-03", "auth.json prelabav", f"mode={_mode(auth)}",
                     "LLM02/ASI03", "chmod 600 auth.json.", "P0", ["Identity"], "L6"))
    try:
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", 6333, timeout=2)
        conn.request("GET", "/collections")
        r = conn.getresponse()
        if r.status == 200:
            cols = [c.get("name", "?") for c in json.loads(r.read().decode()).get("result", {}).get("collections", [])]
            out.append(f("INFO", "MEM-01", f"Qdrant kolekcije (samo imena): {len(cols)}", ", ".join(cols[:12]),
                         "LLM09/ASI06", "Namespace po tenantu + trust-decay + rollback procedura.", "P1",
                         ["Persistence", "Context"], "L2"))
        conn.close()
    except (OSError, ValueError, KeyError):
        out.append(f("INFO", "MEM-02", "Lokalni Qdrant nije dostupan", "127.0.0.1:6333",
                     "LLM09/ASI06", "Ako se koristi udaljeni Qdrant, provjeriti namespace/trust iz KB.", "P2",
                     ["Persistence"], "L2"))
    for cand in [HOME / "AGENTS.md", HOME / ".config" / "opencode" / "AGENTS.md"]:
        if cand.exists() and cand.stat().st_mode & 0o002:
            out.append(f("MEDIUM", "AIF-01", f"Identity-fajl world-writable: {cand}", f"mode={_mode(cand)}",
                         "AST03", "Ukinuti other-write (zaštita SOUL/MEMORY/AGENTS).", "P0",
                         ["Identity", "Persistence"], "L6"))
    audit_log = HOME / "kpro-lab" / "agent-audit-log"
    if audit_log.is_dir():
        out.append(f("INFO", "ARTEX-01", "Agent audit-trag postoji", str(audit_log),
                     "ASI10/ASI08", "Proširiti na tool-pozive + inter-agent poruke (tamper-evident).", "P1",
                     ["Opacity"], "L5"))
    else:
        out.append(f("LOW", "ARTEX-02", "Nema lokalnog agent audit-traga", str(audit_log),
                     "ASI10/Governance", "Uspostaviti immutable log odluka prije red-teama.", "P1",
                     ["Opacity"], "L5"))
    manifests = _find_manifests(roots)
    unpinned = []
    for mf in manifests[:400]:
        try:
            text = Path(mf).read_text(errors="ignore")
        except OSError:
            continue
        if mf.endswith("requirements.txt") or "/requirements" in mf:
            bare = [l.strip() for l in text.splitlines()
                    if l.strip() and not l.strip().startswith(("#", "-"))]
            if bare and not all("==" in l or "://" in l for l in bare):
                unpinned.append(mf)
        elif mf.endswith("package.json"):
            try:
                deps = json.loads(text).get("dependencies", {})
                if any(v.strip().startswith(("^", "~", "*", ">=", "x")) or v.strip() in ("*", "latest")
                       for v in deps.values() if isinstance(v, str)):
                    unpinned.append(mf)
            except (json.JSONDecodeError, AttributeError):
                pass
    out.append(f("INFO", "SUPPLY-03", f"SBOM-manifesti: {len(set(manifests))}, nepinirano: {len(set(unpinned))}",
                 ", ".join(sorted(set(unpinned))[:5]) or "sve pinirano ili nema manifesta",
                 "LLM04/CycloneDX", "Unpinirano pinati (== / lockfile) kao podlogu SBOM-u.", "P2",
                 ["Tools"], "L4"))
    tpl_dirs = [HOME / "nuclei-templates", Path.home() / ".local" / "nuclei-templates"]
    newest = 0
    import time as _t
    for td in tpl_dirs:
        if td.is_dir():
            for y in td.rglob("*.yaml"):
                try:
                    newest = max(newest, y.stat().st_mtime)
                except OSError:
                    pass
                if newest > _t.time() - 1:
                    break
    if not newest:
        out.append(f("INFO", "SCAN-04", "Nuclei templejti nisu nađeni", "nuclei-templates/",
                     "sec-test", "Pokrenuti `nuclei -update-templates` prije prvog sec-testa.", "P2", [], ""))
    elif _t.time() - newest > 30 * 86400:
        out.append(f("LOW", "SCAN-04", "Nuclei templejti stariji od 30 dana",
                     f"najnoviji: {_t.strftime('%Y-%m-%d', _t.localtime(newest))}",
                     "sec-test", "Osvježiti templejte prije sec-testa.", "P2", [], ""))
    return out


def _find_manifests(roots):
    found = []
    for base in sorted(set(roots)):
        bp = Path(base)
        if not bp.is_dir():
            continue
        for mf in sorted(bp.glob("requirements*.txt")) + sorted(bp.glob("package.json")) \
                + sorted(bp.glob("pyproject.toml")) + sorted(bp.glob("go.mod")) + sorted(bp.glob("Cargo.toml")):
            found.append(str(mf))
        try:
            subs = [p for p in bp.iterdir() if p.is_dir()]
        except OSError:
            continue
        for sub in subs[:200]:
            for mf in sorted(sub.glob("requirements*.txt")) + sorted(sub.glob("package.json")):
                found.append(str(mf))
    return sorted(set(found))


def _sbom_components(manifests):
    import uuid as _uuid
    comps = []
    for mf in manifests[:400]:
        try:
            text = Path(mf).read_text(errors="ignore")
        except OSError:
            continue
        if mf.endswith("requirements.txt") or "/requirements" in mf:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith(("#", "-")):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)==([^;\s]+)", line)
                if m:
                    name, ver = m.group(1).lower(), m.group(2)
                    comps.append({"type": "library", "bom-ref": f"pkg:pypi/{name}@{ver}",
                                  "name": name, "version": ver, "purl": f"pkg:pypi/{name}@{ver}",
                                  "evidence": mf})
        elif mf.endswith("package.json"):
            try:
                deps = json.loads(text).get("dependencies", {})
            except (json.JSONDecodeError, AttributeError):
                continue
            for name, ver in deps.items():
                if not isinstance(ver, str):
                    continue
                clean = ver.strip().lstrip("^~>=<").strip() or "unknown"
                comps.append({"type": "library", "bom-ref": f"pkg:npm/{name}@{clean}",
                              "name": name, "version": clean, "purl": f"pkg:npm/{name}@{clean}",
                              "evidence": mf})
    seen, uniq = set(), []
    for c in comps:
        if c["bom-ref"] not in seen:
            seen.add(c["bom-ref"])
            uniq.append({k: v for k, v in c.items() if k != "evidence"})
    return uniq


def cmd_sbom(args):
    import uuid as _uuid, datetime as _dt
    facts = collect()
    roots = _scan_roots(facts) + [str(Path(__file__).parent)]
    comps = _sbom_components(_find_manifests(roots))
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{_uuid.uuid4()}",
            "version": 1, "metadata": {"timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                                       "tools": {"components": [{"type": "application", "name": "hanchupa",
                                                                  "version": "1.4.0"}]}},
            "components": comps}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=1))
    print(f"SBOM: {len(comps)} komponenti → {out}/sbom.cdx.json (CycloneDX 1.6)")


def _listening_sockets():
    """Parse /proc/net/tcp{,6} — read-only popis slušajućih socketa. Vraća [(ip, port)]."""
    out = []
    for fn in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(fn).read_text().splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            p = ln.split()
            if len(p) < 4 or p[3] != "0A":
                continue
            try:
                ip_hex, port_hex = p[1].rsplit(":", 1)
                port = int(port_hex, 16)
                if len(ip_hex) == 8:
                    ip = ".".join(str(int(ip_hex[i:i + 2], 16)) for i in (6, 4, 2, 0))
                else:
                    ip = "::" if set(ip_hex) == {"0"} else "v6"
                out.append((ip, port))
            except ValueError:
                pass
    return out


SENSITIVE_PORTS = {6333: "qdrant", 6334: "qdrant-grpc", 11434: "ollama", 5432: "postgres",
                   3306: "mysql", 27017: "mongo", 6379: "redis", 9200: "elastic",
                   13100: "ghidra", 13101: "ghidra-ssl", 13102: "ghidra-stream"}


def run_rules_kb2(d):
    """Drugi sloj KB-pravila: mreža, Qdrant dubina, memorijski fajlovi, governance."""
    out = []
    socks = _listening_sockets()
    if socks:
        wild = sorted({port for ip, port in socks if ip in ("0.0.0.0", "::", "v6")})
        out.append(f("INFO", "NET-01", f"Slušajućih portova: {len(socks)}",
                     "wildcard: " + (", ".join(map(str, wild)) or "nema"),
                     "CERT-EU/immediate", "Uporediti s inventarom izloženosti; samo nužni vani.", "P1",
                     ["Tools"], "L4"))
        risky = [(p, SENSITIVE_PORTS[p]) for p in wild if p in SENSITIVE_PORTS]
        if risky:
            out.append(f("MEDIUM", "NET-02", "Osjetljiv servis na wildcard-bindu",
                         ", ".join(f"{p} ({s})" for p, s in risky),
                         "CERT-EU/ASI03", "Vezati na localhost/tailnet ili firewall; provjeriti auth.",
                         "P0", ["Identity", "Tools"], "L4"))
    try:
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", 6333, timeout=2)
        conn.request("GET", "/collections")
        r = conn.getresponse()
        if r.status == 200:
            for c in json.loads(r.read().decode()).get("result", {}).get("collections", []):
                name = c.get("name", "?")
                try:
                    c2 = http.client.HTTPConnection("127.0.0.1", 6333, timeout=2)
                    c2.request("GET", f"/collections/{name}")
                    r2 = c2.getresponse()
                    if r2.status == 200:
                        res = json.loads(r2.read().decode()).get("result", {})
                        pts = res.get("points_count", "?")
                        out.append(f("INFO", "MEM-03", f"Qdrant '{name}': {pts} tačaka",
                                     "samo metapodaci", "LLM09/ASI06",
                                     "Trust-decay + rollback procedura za velike kolekcije.", "P2",
                                     ["Persistence", "Context"], "L2"))
                    c2.close()
                except (OSError, ValueError, KeyError):
                    pass
        conn.close()
    except (OSError, ValueError, KeyError):
        pass
    mem_hits = []
    for base in [str(HOME), str(HOME / ".config" / "opencode")] + [v["path"] for v in d["skills"].values()][:50]:
        for fn in ("MEMORY.md", "SOUL.md", "AGENTS.md"):
            p = Path(base) / fn
            try:
                if p.is_file():
                    mem_hits.append(f"{p} ({_mode(p)})")
            except OSError:
                pass
    if mem_hits:
        out.append(f("INFO", "MEM-04", f"Memorijski/identity fajlovi: {len(mem_hits)}",
                     "; ".join(mem_hits[:8]), "AST03/ASI06",
                     "Samo nužnima write; ostalo read-only.", "P1",
                     ["Persistence", "Identity"], "L2"))
    tier_bits = []
    if d["scanners"].get("nuclei") or any(v["count"] for v in d["skills"].values()):
        tier_bits.append("AT4 (code-executing alati/agent-skills prisutni)")
    if d["mcp"]:
        tier_bits.append("AT2/AT5 (platform + vlastiti agenti preko MCP-a)")
    tier_bits.append("AT0 (shadow AI) — neprovjereno, popisati")
    out.append(f("INFO", "GOV-01", "Procjena adoption-tiera (heuristika)",
                 "; ".join(tier_bits), "Governance/maturity",
                 "Dovesti upravljanje na najviši pronađeni tier; AT0 popisati prvo.", "P1",
                 ["Identity"], "L6"))
    gov_docs = [p for pat in ("*incident*", "*AI-Act*", "*eu-act*", "*AI_ACT*")
                for p in Path(str(HOME / "kpro-lab")).glob(pat)]
    if gov_docs or (HOME / "kpro-lab" / "audit").is_dir():
        out.append(f("INFO", "GOV-02", "Governance artefakti postoje",
                     ", ".join(p.name for p in gov_docs[:5]) or "audit/ dir",
                     "Governance/NIS2", "Držati incident-trag i AI Act zapise ažurnima.", "P2", [], "L6"))
    else:
        out.append(f("LOW", "GOV-02", "Nema incident/AI-Act zapisa", "kpro-lab bez tragova",
                     "Governance/NIS2", "Uspostaviti incident-log (DORA 4h / NIS2 24h ritam).", "P1", [], "L6"))
    return out


SPARK = "▁▂▃▄▅▆▇█"


def _sparkline(scores):
    return "".join(SPARK[min(7, max(0, int(s) * 8 // 101))] for s in scores)


def cmd_init_gov(args):
    out = Path(args.out) / "gov"
    out.mkdir(parents=True, exist_ok=True)
    (out / "INCIDENT-LOG.md").write_text(
        "# Incident log (DORA 4h / NIS2 24h ritam)\n\n"
        "| Datum | Nalaz ID | Opis | Ozbiljnost | Status | Prijavljeno |\n"
        "|---|---|---|---|---|---|\n| | | | | otvoren | |\n")
    (out / "AI-ACT-RECORD.md").write_text(
        "# AI Act zapis (Art. 4 pismenost, Art. 5/50 trijaža)\n\n"
        "## Obuke\n\n| Datum | Uloga | Tema | Materijal |\n|---|---|---|---|\n| | | | |\n\n"
        "## Trijaža\n\n- [ ] Zabranjene prakse (Art. 5): NE\n- [ ] Obaveze transparentnosti (Art. 50): NE\n"
        "- [ ] Visokorizični deployer (human oversight): NE\n")
    print(f"Governance predlošci → {out}/ (INCIDENT-LOG.md, AI-ACT-RECORD.md)")


def cmd_audit(args):
    import datetime as _dt
    facts = collect()
    findings = run_rules(facts)
    if args.json:
        print(json.dumps({"facts": facts, "findings": findings, "score": score(findings)}, indent=1))
        return
    sc = write_reports(findings, facts, Path(args.out))
    trend = ""
    try:
        lastp = Path(args.out) / ".hanchupa-last.json"
        hist = []
        if lastp.exists():
            old = json.loads(lastp.read_text())
            hist = old.get("history", [])
            if not hist and "score" in old:
                hist = [{"score": old["score"], "date": old.get("date", "?"),
                         "findings": old.get("findings", "?")}]
        if hist and isinstance(hist[-1].get("score"), int) and hist[-1]["score"] != sc:
            trend = f"  trend: {hist[-1]['score']} → {sc} ({sc - hist[-1]['score']:+d}, n={len(hist) + 1})"
        hist.append({"score": sc, "date": _dt.date.today().isoformat(), "findings": len(findings)})
        lastp.write_text(json.dumps({"history": hist[-20:]}))
        trend += f"  [{_sparkline([h['score'] for h in hist[-20:] if isinstance(h.get('score'), int)])}]"
    except OSError:
        pass
    deep_note = ""
    if args.deep:
        sib = Path(__file__).parent.parent / "agentmujo-security-auditor" / "run_audit.py"
        if sib.is_file():
            sout = Path(args.out) / "sibling"
            try:
                r = subprocess.run([sys.executable, str(sib), "--out", str(sout)],
                                   capture_output=True, text=True, timeout=300)
                m = re.search(r"SECURITY SCORE:\s*(\d+)", r.stdout)
                sscore = m.group(1) if m else "?"
                deep_note = f"  sibling-auditor: {sscore}/100 ({sout}/audit-report.md)"
                rep_path = Path(args.out) / "audit-report.md"
                rep_path.write_text(rep_path.read_text() + "\n## Sibling dubinski audit\n\n"
                                    f"- skor: `{sscore}/100`\n- izvještaj: `{sout}/audit-report.md`\n")
            except (OSError, subprocess.TimeoutExpired) as e:
                deep_note = f"  sibling-auditor GREŠKA: {e}"
        else:
            deep_note = "  sibling-auditor: NEMA (klonirati agentmujo-security-auditor pored hanchupe)"
    crit = sum(1 for x in findings if x["severity"] == "CRITICAL")
    high = sum(1 for x in findings if x["severity"] == "HIGH")
    print(f"HANCHUPA SCORE: {sc}/100  (CRITICAL={crit} HIGH={high} ukupno={len(findings)}){trend}{deep_note}")
    print(f"izvještaj: {args.out}/audit-report.md  fix-plan: {args.out}/fix-plan.md")
    if args.fail_under is not None and sc < args.fail_under:
        print(f"FAIL-UNDER: {sc} < {args.fail_under} — CI gate pao.")
        sys.exit(1)


AUTO_FIXABLE = {"CFG-02", "SSH-01", "SSH-02", "IDENT-02", "IDENT-03", "AIF-01", "SECRET-02"}


def _fix_targets(rid, facts):
    """Vraća [(path, mode)] za poznate ID-ove; samo chmod, nikad sadržaj."""
    t = []
    if rid == "CFG-02" and facts.get("opencode_json"):
        t.append((facts["opencode_json"]["path"], 0o600))
    elif rid == "SSH-01":
        t.append((str(HOME / ".ssh"), 0o700))
    elif rid == "SSH-02":
        for name, mode in facts.get("ssh", {}).items():
            if name != "dir_mode" and mode not in ("0o600", "0o400", "?"):
                t.append((str(HOME / ".ssh" / name), 0o600))
    elif rid == "IDENT-02":
        t.append((str(HOME / ".secrets"), 0o700))
    elif rid == "IDENT-03":
        t.append((str(HOME / ".config" / "opencode" / "auth.json"), 0o600))
    elif rid == "AIF-01":
        for cand in [HOME / "AGENTS.md", HOME / ".config" / "opencode" / "AGENTS.md"]:
            if cand.exists() and cand.stat().st_mode & 0o002:
                cur = stat.S_IMODE(cand.stat().st_mode)
                t.append((str(cand), cur & ~0o002))
    elif rid == "SECRET-02":
        for dot in facts.get("dotenv", []):
            t.append((dot, 0o600))
    return t


def cmd_apply(args):
    facts = collect()
    findings = {x["id"]: x for x in run_rules(facts)}
    plan = []
    for rid in args.id:
        if rid not in AUTO_FIXABLE:
            print(f"{rid}: NIJE auto-fixable — uradi ručno po fix-planu."); continue
        if rid not in findings:
            print(f"{rid}: nije nađen u zadnjem auditu — ništa za popraviti."); continue
        for path, mode in _fix_targets(rid, facts):
            plan.append((rid, path, mode))
    if not plan:
        print("Nema izvodljivih primjena."); return
    print("Plan primjene (samo chmod, sadržaj se ne dira):")
    for rid, path, mode in plan:
        print(f"  {rid}: {path} → {oct(mode)}")
    if not args.yes:
        ans = input("Primijeniti? (da/NE) ").strip().lower()
        if ans not in ("da", "yes", "y"):
            print("Odustano."); return
    applied = []
    for rid, path, mode in plan:
        try:
            old = stat.S_IMODE(os.stat(path).st_mode)
            os.chmod(path, mode)
            applied.append({"id": rid, "path": path, "old": oct(old), "new": oct(mode)})
            print(f"OK {rid}: {path} {oct(old)} → {oct(mode)}")
        except OSError as e:
            print(f"GREŠKA {rid}: {path}: {e}")
    try:
        logp = Path("audit") / ".hanchupa-applied.json"
        logp.parent.mkdir(parents=True, exist_ok=True)
        hist = json.loads(logp.read_text()) if logp.exists() else []
        import datetime as _dt
        hist.append({"date": _dt.date.today().isoformat(), "applied": applied})
        logp.write_text(json.dumps(hist, indent=1))
    except OSError:
        pass
    print("Ponovno pokreni audit za potvrdu (fix-plan redoslijed ostaje).")


def cmd_inventory(args):
    facts = collect()
    reg_path = Path(__file__).parent / "modules" / "redteam-registry.json"
    reg = json.loads(reg_path.read_text()) if reg_path.exists() else {}
    root = Path(__file__).parent.parent
    print("== harness ==")
    print(f"user={facts['user']} uid={facts['uid']}")
    print("== siblings ==")
    for s in ["agents-security-tools", "agentmujo-security-auditor",
              "agentmujo-git-auditor", "euact"]:
        where = root / s
        print(f"  {s}: {'DA @ ' + str(where) if where.is_dir() else 'NEMA (klonirati pored hanchupe)'}")
    print("  AgentMujoKapetan: privatan katalog (samo referenca)")
    print("== skills ==")
    for k, v in facts["skills"].items():
        print(f"  {k}: {v['count']} @ {v['path']}")
    print("== mcp ==", ", ".join(facts["mcp"]) or "nema")
    print("== scanners ==")
    for k, v in facts["scanners"].items():
        print(f"  {k}: {v or 'NEMA'}")
    print("== red-team registar ==")
    for t in reg.get("tools", []):
        inst = shutil.which(t["name"]) if t["name"] in ("nuclei", "nmap", "sqlmap", "nikto") else None
        print(f"  {t['name']}: {t['repo']} [{t['license']}] — {t['use']}")
        print(f"    instalirano: {inst or 'NEMA (' + t['install'] + ')'}")
    tpl = [p for p in [HOME / "nuclei-templates"] if p.is_dir()]
    if tpl:
        n = sum(1 for _ in tpl[0].rglob("*.yaml"))
        print(f"== nuclei templejti == {n} (svježe: hanchupa audit → SCAN-04)")
    print(f"== baza znanja == {'DA (' + str(facts['kb_entries']) + ')' if facts['kb'] else 'NEMA @ ' + str(KB_DEFAULT)}")


def _load_scope(path):
    """Minimalni parser allow/deny yaml (domain:/ip:/cidr: liste). Bez vanjskih zavisnosti."""
    data, cur = {"domain": [], "ip": [], "cidr": []}, None
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.match(r"^(\w+):\s*$", line)
        if m and m.group(1) in data:
            cur = m.group(1)
            continue
        m = re.match(r"^\s+-\s+(\S+)", line)
        if m and cur:
            data[cur].append(m.group(1))
    return data


def cmd_sectest(args):
    allow = _load_scope(args.allow)
    deny = _load_scope(args.deny)
    tgt = args.target
    blocked = [b for sec in deny.values() for b in sec if b and b in tgt]
    if blocked:
        print(f"DENY-HIT: meta '{tgt}' poklapa se s deny-listom {blocked} — STANI. (deny pobjeđuje allow)");
        sys.exit(2)
    in_allow = any(a and a in tgt for sec in allow.values() for a in sec)
    print(f"meta: {tgt} | allow-lista: {'DA' if in_allow else 'NE — meta nije u allow.yaml'} | deny: čisto")
    print("NAPOMENA: statički pregled ne vidi runtime-konstrukcije; ovo je guard-rail, ne garancija.")
    if not args.i_am_authorized or not in_allow:
        print("DRY-RUN: šta bi se radilo → nuclei -u <meta> -severity info,low,medium (-silent).")
        print("Za pravo skeniranje: meta MORA biti u allow.yaml + --i-am-authorized + pisana autorizacija.")
        return
    nuc = shutil.which("nuclei")
    if not nuc:
        print("nuclei nije instaliran — vidi modules/redteam-registry.json."); sys.exit(3)
    sev = "info,low,medium" if not os.environ.get("HANCHUPA_FULL") else "info,low,medium,high,critical"
    cmd = [nuc, "-u", tgt, "-severity", sev, "-silent", "-nc", "-timeout", "10"]
    if args.out:
        Path(args.out).mkdir(parents=True, exist_ok=True)
        cmd += ["-json-export", str(Path(args.out) / "nuclei.jsonl")]
    print("POKREĆEM:", " ".join(cmd))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=int(args.timeout))
        print(r.stdout[-6000:] or "(nema nalaza)")
    except subprocess.TimeoutExpired:
        print(f"TIMEOUT {args.timeout}s — prekinuto (blast-radius cap).")


def main():
    ap = argparse.ArgumentParser(prog="hanchupa", description="Hanchupa — audit (default) i sec-test (gated).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit"); a.add_argument("--out", default="audit"); a.add_argument("--json", action="store_true"); a.add_argument("--fail-under", type=int, default=None); a.add_argument("--deep", action="store_true"); a.set_defaults(fn=cmd_audit)
    b = sub.add_parser("inventory"); b.set_defaults(fn=cmd_inventory)
    c = sub.add_parser("sec-test"); c.add_argument("--target", required=True)
    c.add_argument("--allow", required=True); c.add_argument("--deny", required=True)
    c.add_argument("--i-am-authorized", action="store_true"); c.add_argument("--timeout", default="300")
    c.add_argument("--out", default=None)
    c.set_defaults(fn=cmd_sectest)
    s = sub.add_parser("sbom"); s.add_argument("--out", default="audit"); s.set_defaults(fn=cmd_sbom)
    p = sub.add_parser("apply"); p.add_argument("--id", action="append", required=True)
    p.add_argument("--yes", action="store_true"); p.set_defaults(fn=cmd_apply)
    g = sub.add_parser("init-gov"); g.add_argument("--out", default="audit"); g.set_defaults(fn=cmd_init_gov)
    args = ap.parse_args(); args.fn(args)


if __name__ == "__main__":
    main()
