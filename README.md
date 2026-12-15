# Hanchupa — audit i sec-test za OpenCode i harness-e

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](hanchupa.py)
[![Version](https://img.shields.io/badge/Version-1.7.0-orange.svg)](SKILL.md)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL-lightgrey.svg)](README.md)
[![No dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen.svg)](hanchupa.py)

Jedan alat, dva režima: **AUDIT** (default, read-only, ocjena 0–100 + fix-plan) i **SEC-TEST** (uz autorizaciju i opseg, default DRY-RUN). Bez vanjskih Python zavisnosti — samo standardna biblioteka.

```bash
python3 hanchupa.py audit --out audit/       # read-only audit, ocjena 0-100
python3 hanchupa.py inventory                # šta postoji: harness, skillovi, alati, KB
python3 hanchupa.py sbom --out audit          # CycloneDX 1.6 SBOM iz pronađenih manifesta
python3 hanchupa.py apply --id CFG-02         # gated primjena safe-dozvola (samo chmod, uz potvrdu)
python3 hanchupa.py audit --out audit --deep  # + sibling dubinski audit u audit/sibling/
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

## Šta provjerava (36 pravila)

| Grupa | Pravila | Max težina |
|---|---|---|
| Harness/identitet | HOST-01, SSH-01/02, IDENT-01/02/03 (secrets-dir imena, auth.json) | CRITICAL |
| Config/MCP | CFG-01/02, MCP-01/02 (7 servera, parsabilnost, dozvole) | HIGH |
| Skillovi | SKILL-01/02, LLM08-01 (literal-tajne, placeholder-filter), SUPPLY-01/02 (curl-pipe, unpinirane zavisnosti), EXT-01 (eksterni domeni), AIF-01 (identity-fajlovi) | HIGH |
| Tajne | SECRET-01/02 (env-imena, .env) | MEDIUM |
| Memorija | MEM-01/02 (Qdrant kolekcije — samo imena) | INFO |
| Skeneri/KB/trag | SCAN-01/02/03, SCAN-04 (svježina templejta), KB-01/02, ARTEX-01/02 (audit-trag) | LOW |
| Mreža (CERT-EU) | NET-01 (slušajući portovi/wildcard), NET-02 (osjetljivi servisi na wildcardu) | MEDIUM |
| Memorija dubinski | MEM-03 (Qdrant broj tačaka), MEM-04 (memory/identity fajlovi) | INFO |
| Governance | GOV-01 (adoption-tier heuristika AT0–AT5), GOV-02 (incident/AI-Act zapisi) | LOW |
| SBOM-spremnost | SUPPLY-03 (manifest-inventar + pin-status), `sbom` komanda (CycloneDX 1.6 JSON) | INFO |

Svaki nalaz nosi OWASP mapiranje (LLM/ASI/AST), P-tier, **MAESTRO sloj (L1–L8)** i **AIVSS faktore** (10 amplifikacijskih faktora v0.8) — spremno za skoriranje po v1.0 lookup-tabelama nakon 20.12.2026.

## CI gate i trend

`--fail-under N` ruši CI (exit 1) kad je ocjena ispod praga — obrazac AgentGuardian CI-gatea. Svaki prolaz pamti ocjenu u `audit/.hanchupa-last.json` pa sljedeći ispisuje trend (`84 → 86 (+2)`).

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

Hanchupa ne vendora tuđi kod. Sibling-repozitoriji žive pored Hanchupe (`/home/sha/agents-security-tools`, `agentmujo-security-auditor`, `agentmujo-git-auditor`, `euact`); `inventory` ih prijavljuje a audit ih preporučuje po fazi (`modules/siblings.md`).

## Gated primjena (apply)

`apply --id CFG-02 [--id ...] [--yes]` popravlja **samo dozvole** (chmod) za poznate ID-ove (CFG-02, SSH-01/02, IDENT-02/03, AIF-01, SECRET-02); sve ostalo odbija uz uputu na fix-plan. Bez `--yes` traži eksplicitnu potvrdu; svaka primjena se zapisuje u `audit/.hanchupa-applied.json` (stara → nova dozvola). Nakon primjene obavezan re-audit.

## Roadmap

- [x] v1.0.0 — audit engine, inventory, nuclei-omotač, deny-lista
- [x] v1.1.0 — sibling-detekcija, allow/deny primjeri, KB-matrica
- [x] v1.2.0 — KB-audit: LLM08 literal-tajne, supply-chain, eksterni domeni, Qdrant, identiteti, AIVSS faktori + MAESTRO sloj
- [x] v1.4.0 — CycloneDX SBOM generator, MAESTRO-slojevi u izvještaju, nuclei JSON dokazi
- [x] v1.6.0 — `audit --deep` (sibling bridge), historija ocjena n=20
- [x] v1.7.0 — KB-ekspanzija: NET izloženost, Qdrant dubina, memory-fajlovi, governance-tier, registry install-status
- [ ] v1.8.0 — AIVSS v1.0 lookup-skoriranje (nakon 20.12.2026)

## Doprinos i sigurnost

PR-ovi dobrodošli; pravila audit-kvalitete vrijede i za ovaj repo (svaki nalaz s dokazom, bez nagađanja). Ranjivosti u samoj Hanchupi prijaviti odgovorno — ne javnim issueom ako je eksploatabilna. Licenca: MIT.
