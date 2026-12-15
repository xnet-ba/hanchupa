# Hanchupa na ROG labu (Windows 11 + WSL)

K.PRO je primarni audit-host; ROG (laptop, RTX 4060) radi iste provjere nad svojim harnessom.

## WSL Ubuntu (preporučeno)

```bash
cd ~ && git clone https://github.com/xnet-ba/hanchupa && cd hanchupa
python3 hanchupa.py audit --out audit        # isti engine, stdlib only
python3 hanchupa.py inventory
```

`~/.config/opencode/opencode.json`, `~/.agents/skills` i `~/.ssh` postoje i u WSL-u — ista pravila vrijede (CFG-02, SSH-02, IDENT-*). `HANCHUPA_KB` postaviti na sinkroniziranu bazu znanja ili ostaviti ugrađenu kb-matricu.

## Windows (nativno)

Python 3.11+ s python.org; `nuclei` binary s GitHub releases (windows_amd64.zip) u PATH. Qdrant/`/proc` provjere se graciozno preskaču (MEM-02, NET-01 INFO) — ostalo radi.

## ROG-specifično

- Kapetan katalog (`xnet-ba/AgentMujoKapetan`, privatan) je ROG inventar alata — `inventory` ga referencira, ne kopira.
- Red-team alati (pentestgpt legacy + Ollama, Bug Hunter) ciljano idu na ROG (GPU/lokalni modeli); K.PRO ostaje CPU-audit host.
- Sec-test samo prema pisano odobrenim metama; deny-lista obavezna na obje mašine.
