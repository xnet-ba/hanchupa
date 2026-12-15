# Hanchupa kontrolna matrica (sažetak baze znanja)

Puna verzija: `HANCHUPA_KB` (`/home/sha/kpro-lab/baza-znanja`, 12 unosa). Ovo je radni sažetak da Hanchupa radi i bez KB-a (npr. ROG laptop offline).

## Rizici → provjere

| Rizik | Provjera u Hanchupi | Pravilo |
|---|---|---|
| LLM01 Prompt injection (pooling/persistence/agentic-execution) | ulazni kanali: RAG, tool-output, memorija = nepouzdani | sav NL-ulaz sanitizirati; memorija se skenira prije upisa |
| LLM02 Secrets disclosure | SECRET-01/02, CFG-02, SSH-02 | vrijednosti se nikad ne čitaju; 600 na ključeve/config |
| LLM08 Hidden context exposure | system-promptovi i skill-definicije bez tajni | autorizacija nikad samo tajnošću konteksta |
| LLM09 Vector/embedding slabosti | Qdrant namespace + trust-decay | per-tenant namespace, rollback |
| ASI02/LLM03 Excessive agency + tool misuse | allow/deny, allowlist alata, dry-run | least-privilege po alatu; dry-run prije delete/transfer/publish |
| ASI03 Identity abuse / NHI | task-scoped JIT tokeni, per-session izolacija | inventar identiteta; re-auth na promjeni konteksta; HITL za privilegirano |
| ASI04/LLM04 Supply chain | pin hash/commit, SBOM/AIBOM, kill-switch | MCP + skillovi samo s allowliste |
| ASI05 RCE | zabrana eval, sandbox bez root, odvojeno generiranje/izvršenje | human approve za elevated run |
| ASI06 Memory poisoning | segmentacija, provenance, bez auto-re-ingesta | snapshot/rollback memorije |
| ASI07 Inter-agent comm | mTLS/potpis/nonce, typed contracts, atestirani registry | bez open registration |
| ASI08 Cascading | circuit breaker, rate-limit, blast-radius caps, lineage-log | JIT one-time tool-access |
| ASI09 Human-agent trust | multi-step potvrde, preview bez side-effecta, risk-badge | plan-divergence alert |
| ASI10 Rogue agents | watchdog, kill-switch + revokacija, karantin + re-attestation | immutable potpisani log |
| AST01–AST10 (skillovi) | inventar skillova, permission-manifest, intent-level provjera | zaštita SOUL/MEMORY/AGENTS datoteka |
| Zero-trust granica | autorizacija IZVAN modela; AI Threat Boundary | guardrail ≠ dozvola; confused deputy test |
| ARTEX-klasa | `modules/protect-artex.md` | tvrda prisila opsega, approval queue, monitoring AI alata |

## Scoring (AIVSS v0.8 do 20.12.2026, onda v1.0)

`AIVSS = (CVSS + uplift) × mitigacija`; uplift iz 10 faktora (autonomija, alati, jezik, kontekst, nedeterminizam, neprozirnost, perzistencija, identitet, multi-agent, self-mod). Ne usrednjavati nalaze; pojas, ne decimala.
