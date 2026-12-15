# Hanchupa — katalog pravila (36)

Generirano iz `hanchupa.py` (v1.7.0). Svaki nalaz nosi: ozbiljnost, ID, dokaz (fajl:linija ili komanda — vrijednosti tajni nikad), OWASP mapiranje, P-tier (P0 hitno → P2 higijena), MAESTRO sloj (L1–L8) i AIVSS faktore.

Bodovanje: CRITICAL −15, HIGH −8, MEDIUM −4, LOW −1, INFO 0; pod 0. Ne usrednjavati; pojas, ne decimala.

## 1. Harness i identitet

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| HOST-01 | rad kao root | `uid==0` | HIGH | LLM03/ASI02 | P0 / L4 |
| SSH-01 | `~/.ssh` nije 700 | stat mode | MEDIUM | LLM02/NHI | P0 / L6 |
| SSH-02 | prelabav privatni ključ | stat svakog `id_*` (ne `.pub`); CRITICAL ako readable-by-other, inače HIGH | CRIT/HIGH | LLM02/NHI7 | P0 / L6 |
| IDENT-01 | secrets-dir inventar | imena unosa + mode (vrijednosti se ne čitaju) | INFO | NHI/ASI03 | P1 / L6 |
| IDENT-02 | secrets-dir nije 700 | stat mode | HIGH | LLM02/NHI7 | P0 / L6 |
| IDENT-03 | `auth.json` prelabav | stat mode | HIGH | LLM02/ASI03 | P0 / L6 |
| AIF-01 | identity-fajl world-writable | `AGENTS.md` (home + opencode) ima o+w bit | MEDIUM | AST03 | P0 / L6 |

## 2. Config i MCP

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| CFG-01 | `opencode.json` ne postoji | path check | INFO | — | P2 |
| CFG-02 | `opencode.json` čitljiv grupi/ostalima | stat mode ≠ 600 | HIGH | LLM08/LLM02 | P0 / L6 |
| MCP-01 | config se ne parsira | JSON parse greška | MEDIUM | ASI04 | P1 / L7 |
| MCP-02 | inventar MCP servera | ključevi `mcp` sekcije | INFO | ASI04/KC5 | P1 / L7 |

## 3. Skillovi i supply chain

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| SKILL-01 | inventar skillova | broj dir-ova u 3 skill-putanje | INFO | AST09 | P1 |
| SKILL-02 | world-writable skill fajlovi | o+w bit po skill-diru | HIGH | AST01/AST06 | P0 / L4 |
| LLM08-01 | literal-tajna u skill/config fajlu | regex `api_key/secret/token…= "…"` + `sk-/ghp-/AKIA/lfu-` prefiks; placeholder-filter (`...`, YOUR_, example, `read -rsp`…) odbacuje docs-uzorke; vrijednost uvijek REDACTED; prefiks=HIGI, dodjela=MEDIUM trijaža | HIGH/MED | LLM08/LLM02 | P0 / L6 |
| SUPPLY-01 | remote-pipe uzorak | `curl … \| bash` regex u `.md` skillova | MEDIUM | AST02/LLM04 | P0 / L4 |
| SUPPLY-02 | nepinirane zavisnosti | `requirements.txt` bez `==` | LOW | LLM04/AST02 | P2 / L4 |
| SUPPLY-03 | SBOM-spremnost | inventar manifesta (requirements/package.json/pyproject/go.mod/Cargo.toml) + pin-status | INFO | LLM04/CycloneDX | P2 / L4 |
| EXT-01 | eksterni domeni u SKILL.md | URL-regex, github/raw filtrirani; max 15 u dokazu | INFO | AST05 | P1 / L7 |

## 4. Tajne (samo imena, nikad vrijednosti)

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| SECRET-01 | sumnjiva env-imena | regex `key/token/secret/password…` nad imenima varijabli | LOW | LLM02 | P1 |
| SECRET-02 | `.env` na osjetljivim stazama | postojanje `~/.env`, opencode `.env` | MEDIUM | LLM02/AST03 | P0 / L6 |

## 5. Memorija i Qdrant (read-only metapodaci)

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| MEM-01 | Qdrant kolekcije | HTTP GET `/collections` na 127.0.0.1:6333, samo imena | INFO | LLM09/ASI06 | P1 / L2 |
| MEM-02 | lokalni Qdrant nedostupan | connection refused | INFO | LLM09/ASI06 | P2 / L2 |
| MEM-03 | broj tačaka po kolekciji | HTTP GET `/collections/{name}`, samo `points_count` | INFO | LLM09/ASI06 | P2 / L2 |
| MEM-04 | memory/identity fajlovi | `MEMORY.md`/`SOUL.md`/`AGENTS.md` na 3 lokacije + dozvole | INFO | AST03/ASI06 | P1 / L2 |

## 6. Mreža (CERT-EU immediate)

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| NET-01 | slušajući portovi + wildcard | parse `/proc/net/tcp{,6}`, stanje `0A` (LISTEN) | INFO | CERT-EU | P1 / L4 |
| NET-02 | osjetljiv servis na wildcardu | wildcard-port ∩ {qdrant, ollama, postgres, mysql, mongo, redis, elastic, ghidra} | MEDIUM | CERT-EU/ASI03 | P0 / L4 |

## 7. Skeneri, baza znanja, trag

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| SCAN-01 | nuclei prisutan | `which nuclei` | INFO | sec-test | P2 |
| SCAN-02 | nuclei fali | — | LOW | sec-test | P2 |
| SCAN-03 | nmap fali | `which nmap` | INFO | sec-test | P2 |
| SCAN-04 | templejti stari/nema ih | mtime najnovijeg `*.yaml` u `~/nuclei-templates` (>30d LOW, nema INFO) | LOW/INFO | sec-test | P2 |
| KB-01/02 | baza znanja dostupna | `HANCHUPA_KB` dir + broj `.md` | INFO/LOW | — | P2 |
| ARTEX-01/02 | agent audit-trag | `kpro-lab/agent-audit-log` postoji | INFO/LOW | ASI10/Governance | P1 / L5 |

## 8. Governance

| ID | Šta provjerava | Kako | Težina | OWASP | Tier/Layer |
|---|---|---|---|---|---|
| GOV-01 | adoption-tier procjena | heuristika: code-exec alati → AT4; MCP → AT2/AT5; AT0 uvijek neprovjeren | INFO | Governance | P1 / L6 |
| GOV-02 | incident/AI-Act zapisi | glob `*incident*`, `*AI-Act*` u kpro-lab + `audit/` dir | INFO/LOW | Governance/NIS2 | P1/P2 / L6 |

## Auto-fixable (apply)

Samo chmod, uz potvrdu, uz zapisnik: CFG-02, SSH-01, SSH-02, IDENT-02, IDENT-03, AIF-01, SECRET-02. Sve ostalo se odbija uz uputu na fix-plan.
