# Hanchupa — audit i sec-test za OpenCode i harness-e

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](hanchupa.py)
[![Version](https://img.shields.io/badge/Version-1.1.0-orange.svg)](SKILL.md)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL-lightgrey.svg)](README.md)
[![No dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen.svg)](hanchupa.py)

Jedan alat, dva režima: **AUDIT** (default, read-only, ocjena 0–100 + fix-plan) i **SEC-TEST** (uz autorizaciju i opseg, default DRY-RUN). Bez vanjskih Python zavisnosti — samo standardna biblioteka.

```bash
python3 hanchupa.py audit --out audit/       # read-only audit, ocjena 0-100
python3 hanchupa.py inventory                # šta postoji: harness, skillovi, alati, KB
python3 hanchupa.py sec-test --target https://meta.example --allow examples/allow.yaml --deny examples/deny.yaml
```

## Kako radi

```mermaid
flowchart LR
    U[operator] --> H[hanchupa.py]
    H --> A[AUDIT\nread-only provjere]
    H --> I[INVENTORY\nharness + skillovi + alati]
    H --> S[SEC-TEST\ngated: allow/deny + autorizacija]
    A --> R[report + fix-plan]
    S --> N[nuclei wrapper\nseverity info/low/medium]
    KB[(baza znanja\n12 unosa)] -. poziva se .-> A
    S -. poziva se .-> KB
```

Audit nikad ne čita niti ispisuje vrijednosti tajni — samo imena. Izlazi idu u `audit/` (gitignored).

## Šta provjerava (15 pravila)

| ID | Predmet | Težina do |
|---|---|---|
| HOST-01, SSH-01/02 | root, `~/.ssh` dozvole, privatni ključevi | CRITICAL |
| CFG-01/02 | `opencode.json` prisustvo i dozvole | HIGH |
| MCP-01/02 | parsabilnost configa, inventar MCP servera | MEDIUM |
| SKILL-01/02 | inventar skillova, world-writable fajlovi | HIGH |
| SECRET-01/02 | env-imena, `.env` fajlovi | MEDIUM |
| SCAN-01/02/03 | nuclei / nmap prisustvo | LOW |
| KB-01/02 | baza znanja dostupna | LOW |

Bodovanje kompatibilno s `agentmujo-security-auditor`: CRITICAL −15, HIGH −8, MEDIUM −4, LOW −1, INFO 0; pod 0.

## Sec-test upravljanje

- **Default je DRY-RUN** — samo ispisuje šta bi se radilo.
- Pravo skeniranje traži sve troje: meta u `allow.yaml` + `--i-am-authorized` (pisana autorizacija) + čist prolaz `deny.yaml`.
- `allow.yaml` je deklaracija (armi sesiju, ne ograničava). `deny.yaml` je prisila — statički pregled prije svakog poziva; **deny pobjeđuje allow**. Pošteno ograničenje: statički pregled ne vidi runtime-konstrukcije — zato samo odobrene mete.
- Težine default `info,low,medium`; `high,critical` tek uz `HANCHUPA_FULL=1`. Timeout cap protiv runawaya.
- Primjeri: `examples/allow.yaml`, `examples/deny.yaml`.

## Moduli

| Modul | Sadržaj |
|---|---|
| `hanchupa.py` | engine: audit, inventory, sec-test |
| `SKILL.md` | OpenCode skill — router i redoslijed rada |
| `modules/kb-matrix.md` | sažeta kontrolna matrica (radi i bez KB-a) |
| `modules/redteam-registry.json` | 9 vanjskih alata: pentestgpt, hexstrike-ai, agentic-bug-hunter, strix, shannon (AGPL!), pentagi, redamon, nuclei, zimzilla (studija) |
| `modules/protect-artex.md` | zaštita od ARTEX-klase prijetnji |
| `modules/siblings.md` | stariji alati kao pozivi: agents-security-tools, security-auditor, git-auditor, euact, Kapetan |
| `examples/` | allow/deny predlošci |

## Baza znanja (12 unosa, `kpro-lab/baza-znanja`)

OWASP Agentic Top 10 2026 · MAS Threat Modeling (MAESTRO) · Securing Agentic Apps V2 · Agentic Governance 2.01 · Agentic Skills Top 10 (+verbatim izvori) · LLM Top 10 2026 · CoSAI Zero Trust · CERT-EU ARTEX · ZimZilla studija · Red-team alati · AIVSS scoring · CycloneDX. Hanchupa je konzument baze, ne kopija.

## Stariji alati

Hanchupa ne vendora tuđi kod. Ako su sibling-repozitoriji klonirani pored (`../agents-security-tools`, `../agentmujo-security-auditor`, …), `inventory` ih prijavljuje a audit ih preporučuje po fazi (`modules/siblings.md`).

## Roadmap

- [x] v1.0.0 — audit engine, inventory, nuclei-omotač, deny-lista
- [x] v1.1.0 — sibling-detekcija, allow/deny primjeri, KB-matrica
- [ ] v1.2.0 — AIVSS-skoriranje nalaza (v1.0 lookup-tabele nakon 20.12.2026), SBOM inventar
- [ ] v1.3.0 — MAESTRO-mapiranje nalaza po slojevima u izvještaju

## Doprinos i sigurnost

PR-ovi dobrodošli; pravila audit-kvalitete vrijede i za ovaj repo (svaki nalaz s dokazom, bez nagađanja). Ranjivosti u samoj Hanchupi prijaviti odgovorno — ne javnim issueom ako je eksploatabilna. Licenca: MIT.
