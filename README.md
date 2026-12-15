# Hanchupa — audit i sec-test za OpenCode i harness-e

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](hanchupa.py)
[![Version](https://img.shields.io/badge/Version-1.8.0-orange.svg)](SKILL.md)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20WSL-lightgrey.svg)](README.md)
[![No dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen.svg)](hanchupa.py)
[![Rules](https://img.shields.io/badge/Audit%20rules-36-blue.svg)](docs/RULES.md)

Jedan alat, dva režima: **AUDIT** (default, read-only, ocjena 0–100 + fix-plan) i **SEC-TEST** (uz autorizaciju i opseg, default DRY-RUN). Bez vanjskih Python zavisnosti — samo standardna biblioteka. Zasnovan na 12 unosa baze znanja (OWASP, MAESTRO, CoSAI, CERT-EU) i 5 starijih alata.

```bash
python3 hanchupa.py audit --out audit/       # read-only audit, ocjena 0-100
python3 hanchupa.py audit --out audit --deep # + sibling dubinski audit u audit/sibling/
python3 hanchupa.py inventory                # šta postoji: harness, skillovi, alati, KB
python3 hanchupa.py sbom --out audit          # CycloneDX 1.6 SBOM iz pronađenih manifesta
python3 hanchupa.py init-gov --out audit      # incident-log + AI-Act predlošci u audit/gov/
python3 hanchupa.py apply --id CFG-02         # gated primjena safe-dozvola (samo chmod, uz potvrdu)
python3 hanchupa.py sec-test --target https://meta.example --allow examples/allow.yaml --deny examples/deny.yaml
```

## Kako radi

```mermaid
flowchart LR
    U[operator] --> H[hanchupa.py\nstdlib only]
    H --> A[AUDIT\ncollect → 36 pravila → score → report+fix-plan]
    H --> D[AUDIT --deep\n+ sibling auditor → usporedba skorova]
    H --> I[INVENTORY\nharness + skillovi + alati + KB]
    H --> B[SBOM\nmanifesti → CycloneDX 1.6]
    H --> P[APPLY\ngated chmod, potvrda, zapisnik]
    H --> S[SEC-TEST\ngated: allow/deny + autorizacija → nuclei]
    A --> R[audit-report.md\nfix-plan.md\n+ MAESTRO presjek]
    S --> N[nuclei.jsonl dokazi]
    KB[(baza znanja\n12 unosa)] -. poziva se .-> A
    SIB[sibling auditor\n26 provjera] -. poziva se .-> D
```

**Audit pipeline** ima 4 koraka: (1) `collect()` skuplja činjenice read-only (stat dozvola, imena MCP servera/skillova/env-varijabli, Qdrant metapodaci preko HTTP-a, `/proc/net/tcp` listening portovi — vrijednosti tajni se nikad ne čitaju); (2) `run_rules*()` primjenjuje 36 pravila, svako vraća nalaz s dokazom (fajl:linija), OWASP mapiranjem, P-tierom, MAESTRO slojem i AIVSS faktorima; (3) `score()` oduzima po težini (CRITICAL −15, HIGH −8, MEDIUM −4, LOW −1, INFO 0; pod 0, kompatibilno sa sibling-auditorom); (4) `write_reports()` piše `audit-report.md` (nalazi + MAESTRO presjek), `fix-plan.md` (top-down checklista) i pamti ocjenu za trend (`84 → 92 (+8, n=3)`).

**Sec-test gating** je state-machine s 4 kapije: meta mora biti u `allow.yaml` (deklaracija, armi sesiju) → ne smije biti u `deny.yaml` (prisila, statički pregled, deny pobjeđuje allow) → `--i-am-authorized` (pisana autorizacija) → tek onda nuclei s težinama `info,low,medium` (`high,critical` tek uz `HANCHUPA_FULL=1`), timeout capom i JSON dokazima. Bez ijedne kapije: DRY-RUN ispis. Pošteno ograničenje, dokumentirano u kodu i primjerima: statički pregled ne vidi runtime-konstrukcije (`$(…)`, base64, redirecte) — zato samo eksplicitno odobrene mete.

**Apply** popravlja isključivo dozvole (chmod) za 7 poznatih ID-ova, uz interaktivnu potvrdu (ili `--yes`), uz zapisnik stare→nove dozvole; sve ostalo odbija. **SBOM** mapira pronađene manifeste u CycloneDX komponente s purl-ovima. **CI gate** (`--fail-under N`, exit 1) je obrazac AgentGuardian CI-gatea.

## Šta provjerava (36 pravila)

Puni katalog s mehanikom svakog pravila: **[docs/RULES.md](docs/RULES.md)**. Ukratko po grupama:

| Grupa | Pravila | Max težina |
|---|---|---|
| Harness/identitet | HOST-01, SSH-01/02, IDENT-01/02/03 (secrets-dir imena, auth.json), AIF-01 (identity-fajlovi) | CRITICAL |
| Config/MCP | CFG-01/02, MCP-01/02 (parsabilnost, inventar, dozvole) | HIGH |
| Skillovi/supply | SKILL-01/02, LLM08-01 (literal-tajne + placeholder-filter), SUPPLY-01/02 (curl-pipe, unpin), EXT-01 (62 eksterna domena kod nas), SUPPLY-03 (SBOM-spremnost) | HIGH |
| Tajne | SECRET-01/02 (samo imena, nikad vrijednosti) | MEDIUM |
| Memorija/Qdrant | MEM-01/02/03 (kolekcije, broj tačaka — kod nas `zakoni-bh`: 108.971), MEM-04 (memory-fajlovi) | INFO |
| Mreža | NET-01 (710 socketa na Docker-hostu), NET-02 (wildcard osjetljivi servisi — čisto) | MEDIUM |
| Skeneri/KB/trag | SCAN-01–04 (nuclei + 14.633 templejta), KB-01/02, ARTEX-01/02 | LOW |
| Governance | GOV-01 (tier-heuristika), GOV-02 (incident/AI-Act zapisi) | LOW |

Primjer izlaza (stvarni run, kpro lab): `HANCHUPA SCORE: 92/100 (CRITICAL=0 HIGH=0 ukupno=12) trend: 84 → 92 (+8, n=3) sibling-auditor: 59/100` — Hanchupa i sibling-auditor (26 strožih provjera) stoje odvojeno, ne kao prosjek.

## Sec-test, moduli, baza, stariji alati, apply

Kao dosad (upravljanje nepromijenjeno): default DRY-RUN; allow deklarira, deny blokira; težine i timeout cap; primjeri u `examples/`.

| Modul | Sadržaj |
|---|---|
| `hanchupa.py` | engine: audit (+deep), inventory, sec-test, sbom, apply, init-gov |
| `SKILL.md` | OpenCode skill — router i redoslijed rada |
| `docs/RULES.md` | **puni katalog svih 36 pravila** — mehanika, težine, mapiranja |
| `docs/ROG.md` | pokretanje na ROG labu (WSL/Windows) |
| `modules/kb-matrix.md` | sažeta kontrolna matrica (radi i bez KB-a) |
| `modules/redteam-registry.json` | 9 alata s install-statusom: pentestgpt, hexstrike-ai, agentic-bug-hunter, strix, shannon (AGPL!), pentagi, redamon, nuclei, zimzilla (studija) |
| `modules/protect-artex.md` | zaštita od ARTEX-klase prijetnji |
| `modules/siblings.md` | stariji alati kao pozivi: agents-security-tools, security-auditor, git-auditor, euact, Kapetan |

**Baza znanja** (12 unosa, `kpro-lab/baza-znanja`): OWASP Agentic Top 10 · MAS/MAESTRO · Securing V2 · Governance 2.01 · Skills Top 10 · LLM Top 10 · CoSAI Zero Trust · CERT-EU ARTEX · ZimZilla · Red-team alati · AIVSS · CycloneDX. Hanchupa je konzument, ne kopija.

**Apply** (`apply --id … [--yes]`): samo chmod za CFG-02, SSH-01/02, IDENT-02/03, AIF-01, SECRET-02; zapisnik u `audit/.hanchupa-applied.json`; re-audit obavezan.

## CI i cron

```bash
python3 hanchupa.py audit --out audit --fail-under 80   # exit 1 ispod 80
0 6 * * * cd /home/sha/hanchupa && python3 hanchupa.py audit --out audit --fail-under 80
```

## FAQ

**Zašto Hanchupa 92 a sibling 59?** Različiti setovi: Hanchupa 36 harness/KB-pravila, sibling 26 strožih provjera — stoje odvojeno, gleda se gori.
**Zašto LLM08-01 MEDIUM a ne HIGH?** Docs-uzorci (`export FOO="…example…"`) se placeholder-filterom svode na trijažu; pravi format-prefiksi (`sk-/ghp-/AKIA`) ostaju HIGH.
**Je li sec-test siguran na produkciji?** Ne pokretati bez pisane autorizacije; default težine su ne-destruktivne, ali svaki sken je opterećenje — zato DRY-RUN, allow/deny i timeout cap.
**Gdje su tajne u izvještaju?** Nigdje — samo imena fajlova/linija i patterna; vrijednosti se ne čitaju.

## Roadmap

- [x] v1.0.0 → v1.7.0 — vidi git log (audit 36 pravila, deep-bridge, SBOM, apply, CI gate, trend)
- [x] v1.8.0 — `init-gov` predlošci, sparkline trenda, `docs/ROG.md`
- [ ] v1.9.0 — AIVSS v1.0 lookup-skoriranje (nakon 20.12.2026)

## Doprinos i sigurnost

PR-ovi dobrodošli; pravila audit-kvalitete vrijede i za ovaj repo (svaki nalaz s dokazom, bez nagađanja). Ranjivosti u samoj Hanchupi prijaviti odgovorno — ne javnim issueom ako je eksploatabilna. Licenca: MIT.
