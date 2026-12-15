# Hanchupa — audit i sec-test za OpenCode i harness-e

Jedan alat, dva režima: **audit** (default, read-only) i **sec-test** (uz autorizaciju i opseg). Samo standardni Python, bez zavisnosti.

```bash
python3 hanchupa.py audit --out audit/        # read-only audit, ocjena 0-100
python3 hanchupa.py inventory                 # šta postoji: alati, skillovi, KB
python3 hanchupa.py sec-test --target https://meta.example --allow allow.yaml --deny deny.yaml   # DRY-RUN
python3 hanchupa.py sec-test --target https://meta.example --allow allow.yaml --deny deny.yaml --i-am-authorized  # pravo skeniranje
```

## Šta sadrži

- `hanchupa.py` — engine (stdlib only): audit-procjere, bodovanje, inventory, nuclei-omotač s deny-listom.
- `modules/kb-matrix.md` — sažeta kontrolna matrica (OWASP LLM/ASI/AST + MAESTRO + zero-trust + AIVSS).
- `modules/redteam-registry.json` — vanjski alati: pentestgpt, hexstrike-ai, agentic-bug-hunter, strix, shannon (AGPL!), pentagi, redamon, zimzilla (studija, ne alat).
- `modules/protect-artex.md` — zaštita od ARTEX-klase prijetnji.
- `modules/siblings.md` — stariji alati: agents-security-tools, security-auditor, git-auditor, euact, Kapetan katalog.
- Puna baza znanja: `kpro-lab/baza-znanja` (12 unosa) — Hanchupa je konzument, ne kopija.

## Pravila

DRY-RUN je default. Sec-test traži pisanu autorizaciju mete + allow/deny fajlove + `--i-am-authorized`. High/critical nuclei-težine tek uz `HANCHUPA_FULL=1`. Vrijednosti tajni se nikad ne čitaju ni ne ispisuju — samo imena. Izlazi idu u `audit/` (gitignored).

## Licenca

MIT.
