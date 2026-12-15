# Zaštita od ARTEX-klase (autonomni ofanzivni agenti)

Prijetnja: ARTEX i slični (vidi bazu: `cert-eu-artex.md`, `zimzilla.md`) — autonomni agenti pravim alatima, opseg po pravilima+modelu bez tvrde prisile, forkovi žive i nakon takedowana. TTP: T1595 / T1588.002 / T1190.

## Obavezne mjere (Hanchupa audit ih provjerava, sec-test ih primjenjuje)

1. **Inventar izloženosti:** popis internet-facing asseta (Hestia, Appwrite, portali); samo nužni vani; management-paneli van interneta.
2. **Tvrda prisila opsega:** deny-lista se izvršava u omotaču (Hanchupa `sec-test`), ne u promptu. Modelsko "biće poštovano" nije kontrola (zero-trust pravilo).
3. **Approval queue:** svaka state-changing akcija na čekanju dok čovjek ne odobri; Tier-2 klase traže novu potvrdu (ZimZilla-obrazac, ali s vanjskom potvrdom).
4. **Monitoring AI alata:** logirati i sam agentski saobraćaj; hunt-obrasci: automatizirani scanning-potpis, tool-potpisi, neuobičajene eskalacije (EDR).
5. **Niskoznačajni nalazi ostaju:** AI ulančava sitne misconfigove — remediation-ciklus ih ne odbacuje.
6. **Patch-higijena + MFA + WAF + error-sanitizacija** (CERT-EU immediate/short-term liste).
7. **Vlastiti red-team alati** (pentestgpt i dr.) smiju samo na pisano odobrene mete, u sandboxu, s deny-listom — inače smo mi ARTEX.
