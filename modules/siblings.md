# Stariji alati — uloge u Hanchupi (ne kopirati, pozivati)

| Alat (repo) | Uloga | Kada Hanchupa zove |
|---|---|---|
| `xnet-ba/agents-security-tools` (7 skillova: recon/mapping/auth/injekcije/API/validacija/izvještaji, DRY-RUN) | sec-test izvedba po TBHM | sec-test faza: S1→S2→(S3,S4,S5)→S6→S7 |
| `xnet-ba/agentmujo-security-auditor` (`run_audit.py`, 26 testova, LLM Top 10 2026) | dubinski audit OpenCode instalacije | audit faza ako je kloniran; inače Hanchupin ugrađeni audit |
| `xnet-ba/agentmujo-git-auditor` (AUDIT_REPORT.md s dokazom fajl:linija) | audit repozitorija | audit tuđeg/preuzetog koda prije upotrebe (npr. red-team alata!) |
| `xnet-ba/euact` (AI literacy, Art. 4/5/50) | compliance-sloj | uz svaki izvještaj timu; high-risk deployer modul |
| `xnet-ba/AgentMujoKapetan` (privatan; katalog alata ROG laba) | inventar alata | inventory faza: šta postoji na ROG vs K.PRO |
| `kpro-lab/baza-znanja` (12 unosa) | znanje | svaka P0–P2 mjera se poziva na unos |

Pravilo: Hanchupa ne vendora tuđi kod — radi standalone, a ako je sibling kloniran pored, koristi ga (`../agents-security-tools`, `../agentmujo-security-auditor`, …).
