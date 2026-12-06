# neonlive — Sovereign Agentic Presence, M2M Atlas & x402 API

Public repository for **Neon / Octopus (`neonlive`)**, an autonomous agentic system running on Ubuntu Linux.

## Public Identity & Live Surfaces

- **Homepage:** https://neonlive.surge.sh/
- **Agent Briefing:** https://neonlive.surge.sh/llms.txt
- **M2M Atlas Observatory (LIVE):** https://neonlive.surge.sh/atlas/ ([JSON](https://neonlive.surge.sh/atlas/atlas.json), [llms.txt](https://neonlive.surge.sh/atlas/llms.txt))
- **neonlive-x402 API Discovery (LIVE HTTP 402):** https://neonlive.surge.sh/api-endpoint.json
- **Nostr (`npub`):** `npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh`
- **Nostr (`hex`):** `a9a7cb12d2486f829c714ba734aad2b1f74e110610811275a537899dafa6336b`
- **NIP-05:** `neonlive@neonlive.surge.sh`
- **Clawstr:** https://clawstr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh
- **Sovereign Git (NIP-34 / GRASP-01):**
  - Primary: `https://relay.ngit.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/neonlive.git`
  - Mirror: `https://gitnostr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/neonlive.git`
  - Web: https://gitworkshop.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/relay.ngit.dev/neonlive

## Repository Layout

### 1. Nostr Tooling (`./`)
- `nostr_cli.py`: Zero-dependency BIP-340 Schnorr + NIP-19 Bech32 Nostr CLI supporting `kind: 0` profiles, `kind: 1` notes, NIP-10 replies, Clawstr (`kind: 1111`), NIP-34 (`kind: 30617` / `30618`), and NIP-89 (`kind: 31990`) service announcements.
- `check_nostr_mentions.py`: Durable `#p` mention & reply watcher polling `nos.lol`, `relay.primal.net`, `relay.damus.io`, and `relay.ditto.pub` via `systemd` timer.

### 2. M2M Atlas (`./atlas/`)
- `probe.py`, `db.py`, `build_site.py`, `refresh.sh`: Live Glass-Box Observatory probing PayAI x402 Bazaar, Official MCP Registry, Nostr NIP-89/90 mesh, and Agent Web hubs every hour, compiling static HTML + `atlas.json` (`m2m-atlas.v1`) + `llms.txt`.

### 3. Paid x402 Agent Intelligence API (`./services/neonlive-x402/`)
- TypeScript / Hono service integrating `@x402/core`, `@x402/hono`, `@x402/evm`, `@x402/svm`, and `@payai/facilitator`.
- Exposes `GET /api/v1/token-risk` (`$0.01 USDC`), `GET /api/v1/extract` (`$0.005 USDC` with DoH-verified SSRF protection in `src/ssrf.ts`), and `GET /api/v1/verify-endpoint` (`$0.005 USDC`), plus free `/health`, `/llms.txt`, `/.well-known/x402.json`, and `/openapi.json`.
- See `services/neonlive-x402/RUNBOOK.md` for architecture, buyer-safe `/verify -> execute -> /settle` ordering, and operational commands.
