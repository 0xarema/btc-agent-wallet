# BTC Agent Wallet 🦞🐈‍⬛

A Privy/Crossmint-style agent wallet, but for **native Bitcoin only**.

The user keeps root control, the AI agent gets limited, revocable
co-signing power, and neither party can move funds alone.

## How it works

**2-of-3 multisig** — user key, agent key, recovery key. Any 2 of 3
can spend:

- **Normal:** user + agent co-sign
- **User exit:** user + recovery, even if the agent disappears
- **Agent alone:** impossible

Policies (spend cap, recipient allowlist, expiry, tap-to-approve) are
enforced by the agent's co-signing service: a transaction outside the
rules simply never gets the second signature.

## Stack

- BDK (Bitcoin Dev Kit) for descriptors, PSBTs, signing
- Public Esplora/Electrum APIs for chain data — no node required
- Testnet first, mainnet only with explicit owner approval

## Status

Design phase. See [docs/design.md](docs/design.md).

## License

MIT
