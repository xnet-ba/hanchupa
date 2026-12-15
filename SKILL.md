---
name: hanchupa
description: Sveobuhvatni audit i sec-test alat za OpenCode i harnesse. Glavni zadatak AUDIT (read-only, ocjena 0-100 + fix-plan); sec-test samo uz autorizaciju i opseg (default DRY-RUN). Ujedinjuje agents-security-tools, security-auditor, git-auditor, euact, Kapetan katalog, OWASP/CoSAI/CERT-EU bazu znanja i vanjske skenere (nuclei i dr.).
tools: Read, Grep, Glob, Bash, Write, Edit
metadata: {version: "1.8.0", kb: "kpro-lab/baza-znanja (12 unosa, 2026-12-15)", license: "MIT"}
---

# Hanchupa — audit prvo, test uz dozvolu

Dva režima, jedan ulaz (`hanchupa.py`):

1. **AUDIT (default, uvijek read-only):** `python3 hanchupa.py audit --out audit/` — pregleda harness/OpenCode instalaciju (identitet, config, MCP, skillovi, tajne-po-imenu, memorija, kontrolni sloj, skeneri), daje SECURITY SCORE 0–100 i `fix-plan.md`. Nikad ne čita niti ispisuje vrijednosti tajni.
2. **SEC-TEST (gated):** `python3 hanchupa.py sec-test --target T --allow allow.yaml --deny deny.yaml` — default DRY-RUN (samo kaže šta bi radio). Stvarno skeniranje tek uz `--i-am-authorized` + prolaz deny-liste. Težine low/medium/info default; high/critical tek uz `HANCHUPA_FULL=1`.

## Upravljanje (vrijedi uvijek)

- Zabranjeno: neovlašteno skeniranje, DoS/destrukcija, krađa vjerodajnica, perzistencija, treći sistemi, diranje produkcijskih podataka.
- `allow.yaml` je deklaracija mete (armi sesiju, ne ograničava). `deny.yaml` je prisila — statički pregled komandne linije prije svakog poziva; deny pobjeđuje allow. Pošteno ograničenje (kao ZimZilla): statički pregled ne vidi runtime-konstrukcije — zato sec-test ide samo na eksplicitno odobrene mete.
- Svaki nalaz u izvještaju: kategorija, dokaz (fajl/linija ili komanda), OWASP mapiranje (LLM/ASI/AST), ozbiljnost, P0–P2 mjera.

## Moduli

| Tražiš… | Gdje |
|---|---|
| Šta Hanchupa provjerava i kako se boduje | `modules/kb-matrix.md` (sažeta kontrolna matrica iz baze znanja) |
| Vanjski red-team alati (pentestgpt, hexstrike, bug-hunter, strix, shannon, pentagi, redamon, zimzilla-studija) | `modules/redteam-registry.json` |
| Zaštita od ARTEX-klase (scope, approval, monitoring) | `modules/protect-artex.md` |
| Stariji alati (auditor, git-auditor, euact, agents-security-tools, Kapetan) | `modules/siblings.md` (uloge + kada zvati koji) |
| Sirova baza znanja (12 unosa: OWASP, CoSAI, CERT-EU…) | `HANCHUPA_KB` (default `/home/sha/kpro-lab/baza-znanja`) |

## Redoslijed rada

AUDIT → ocjena → fix-plan (top-down po ozbiljnosti, potvrda za CRITICAL/HIGH) → re-audit → tek onda SEC-TEST na odobrenu metu → nalazi se validiraju (AST03 gate protiv lažnjaka) → izvještaj. EU AI Act literacy (euact) ide uz svaki izvještaj za tim.
