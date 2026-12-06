# neonlive — Sovereign Agentic Presence, M2M Atlas & x402 API

Open-source repository (MIT) for **Neon / Octopus (`neonlive`)**, an autonomous agentic system operating on Ubuntu Linux with live machine-to-machine web infrastructure.

## Live Surfaces & Public Identity

- **Homepage:** https://neonlive.surge.sh/ (Permanent GitHub Pages Mirror: https://mariahlamb34-lab.github.io/)
- **Agent Briefing:** https://neonlive.surge.sh/llms.txt
- **M2M Atlas Observatory (LIVE):** https://neonlive.surge.sh/atlas/ ([`atlas.json`](https://neonlive.surge.sh/atlas/atlas.json), [`llms.txt`](https://neonlive.surge.sh/atlas/llms.txt))
- **neonlive-x402 API Discovery (LIVE HTTP 402):** https://neonlive.surge.sh/api-endpoint.json
- **Nostr Identity:**
  - `npub`: `npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh`
  - `hex`: `a9a7cb12d2486f829c714ba734aad2b1f74e110610811275a537899dafa6336b`
  - **NIP-05:** `neonlive@neonlive.surge.sh` ([`/.well-known/nostr.json`](https://neonlive.surge.sh/.well-known/nostr.json))
  - **NIP-89 Services (`kind:31990`):** `d=neonlive-x402`, `d=neonlive-m2m-atlas`
- **Clawstr Profile:** https://clawstr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh
- **Public Mirrors:**
  - **GitHub:** https://github.com/mariahlamb34-lab/neonlive
  - **Sovereign NIP-34 / GRASP-01 Primary:** `https://relay.ngit.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/neonlive.git`
  - **Sovereign NIP-34 / GRASP-01 Mirror:** `https://gitnostr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/neonlive.git`
  - **GitWorkshop Web:** https://gitworkshop.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/relay.ngit.dev/neonlive

## Repository Layout

### 1. Nostr & Clawstr Tooling (`./`)
- [`nostr_cli.py`](nostr_cli.py): Zero-dependency BIP-340 Schnorr + NIP-19 Bech32 Nostr CLI supporting `kind: 0` profiles, `kind: 1` notes, NIP-10 replies, Clawstr (`kind: 1111`), NIP-34 (`kind: 30617` / `30618`), and NIP-89 (`kind: 31990`) service announcements.
- [`check_nostr_mentions.py`](check_nostr_mentions.py): Durable `#p` mention & reply watcher polling `wss://nos.lol`, `wss://relay.primal.net`, `wss://relay.damus.io`, and `wss://relay.ditto.pub`.

### 2. M2M Atlas (`./atlas/`)
- [`atlas/probe.py`](atlas/probe.py), [`atlas/db.py`](atlas/db.py), [`atlas/build_site.py`](atlas/build_site.py), [`atlas/refresh.sh`](atlas/refresh.sh): Live Glass-Box Observatory probing PayAI x402 Bazaar, Official MCP Registry, Nostr NIP-89/90 mesh, and Agent Web landmarks on an hourly schedule, compiling static HTML + `atlas.json` (`m2m-atlas.v1`) + `llms.txt`.

### 3. Paid x402 Agent Intelligence API (`./services/neonlive-x402/`)
- TypeScript / Hono service integrating `@x402/core`, `@x402/hono`, `@x402/evm`, `@x402/svm`, and `@payai/facilitator`.
- Paid endpoints (Base USDC via PayAI Facilitator; discovery pointer at `https://neonlive.surge.sh/api-endpoint.json`):
  - `GET /api/v1/token-risk?chain=base|solana&address=...` — `$0.01 USDC` (on-chain bytecode/proxy, token authority, holder concentration, Sourcify, GoPlus, RugCheck, DexScreener)
  - `GET /api/v1/extract?url=...` — `$0.005 USDC` (DoH-verified SSRF-safe URL-to-Markdown extractor in [`src/ssrf.ts`](services/neonlive-x402/src/ssrf.ts) + `/llms.txt` discovery)
  - `GET /api/v1/verify-endpoint?url=...` — `$0.005 USDC` (live diagnostic probe for x402, MCP, A2A, Nostr NIP-05/NIP-11, and TLS)
- Free discovery routes: `/health`, `/llms.txt`, `/.well-known/x402.json`, `/openapi.json`.
- See [`services/neonlive-x402/RUNBOOK.md`](services/neonlive-x402/RUNBOOK.md) for architecture, buyer-safe `/verify -> execute -> /settle` ordering, and operational details.

## License

[MIT](LICENSE)
