#!/usr/bin/env python3
"""Hanchupa — audit i sec-test za OpenCode i harness-e. Stdlib only, read-only audit."""
import argparse, json, os, re, shutil, socket, stat, subprocess, sys
from pathlib import Path

HOME = Path.home()
KB_DEFAULT = Path(os.environ.get("HANCHUPA_KB", "/home/sha/kpro-lab/baza-znanja"))
SECRET_PAT = re.compile(r"(key|token|secret|password|passwd|credential|auth)", re.I)

DEDUCT = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 4, "LOW": 1, "INFO": 0}


def f(sev, rid, title, evidence, owasp, fix, tier="P1"):
    return {"severity": sev, "id": rid, "title": title, "evidence": evidence,
            "owasp": owasp, "fix": fix, "tier": tier}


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
    return out


def score(findings):
    s = 100
    for x in findings:
        s -= DEDUCT.get(x["severity"], 0)
    return max(0, s)


def write_reports(findings, facts, outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    sc = score(findings)
    rep = [f"# Hanchupa audit-report — SCORE {sc}/100", "",
           f"user={facts['user']} uid={facts['uid']}", ""]
    by_sev = {}
    for x in findings:
        by_sev.setdefault(x["severity"], []).append(x)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        for x in by_sev.get(sev, []):
            rep += [f"## [{sev}] {x['id']} — {x['title']}", f"- dokaz: `{x['evidence']}`",
                    f"- owasp: {x['owasp']} | tier: {x['tier']}", f"- mjera: {x['fix']}", ""]
    (outdir / "audit-report.md").write_text("\n".join(rep))
    fix = [f"# Hanchupa fix-plan (redoslijed: CRITICAL → HIGH → MEDIUM → LOW)",
           "_Potvrda čovjeka obavezna za CRITICAL/HIGH._", ""]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        for x in by_sev.get(sev, []):
            fix.append(f"- [ ] [{sev}] {x['id']}: {x['fix']}  _(dokaz: `{x['evidence']}`)_")
    (outdir / "fix-plan.md").write_text("\n".join(fix) + "\n")
    return sc


def cmd_audit(args):
    facts = collect()
    findings = run_rules(facts)
    if args.json:
        print(json.dumps({"facts": facts, "findings": findings, "score": score(findings)}, indent=1))
        return
    sc = write_reports(findings, facts, Path(args.out))
    crit = sum(1 for x in findings if x["severity"] == "CRITICAL")
    high = sum(1 for x in findings if x["severity"] == "HIGH")
    print(f"HANCHUPA SCORE: {sc}/100  (CRITICAL={crit} HIGH={high} ukupno={len(findings)})")
    print(f"izvještaj: {args.out}/audit-report.md  fix-plan: {args.out}/fix-plan.md")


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
        print(f"  {t['name']}: {t['repo']} [{t['license']}] — {t['use']}")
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
    print("POKREĆEM:", " ".join(cmd))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=int(args.timeout))
        print(r.stdout[-6000:] or "(nema nalaza)")
    except subprocess.TimeoutExpired:
        print(f"TIMEOUT {args.timeout}s — prekinuto (blast-radius cap).")


def main():
    ap = argparse.ArgumentParser(prog="hanchupa", description="Hanchupa — audit (default) i sec-test (gated).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit"); a.add_argument("--out", default="audit"); a.add_argument("--json", action="store_true"); a.set_defaults(fn=cmd_audit)
    b = sub.add_parser("inventory"); b.set_defaults(fn=cmd_inventory)
    c = sub.add_parser("sec-test"); c.add_argument("--target", required=True)
    c.add_argument("--allow", required=True); c.add_argument("--deny", required=True)
    c.add_argument("--i-am-authorized", action="store_true"); c.add_argument("--timeout", default="300")
    c.set_defaults(fn=cmd_sectest)
    args = ap.parse_args(); args.fn(args)


if __name__ == "__main__":
    main()
