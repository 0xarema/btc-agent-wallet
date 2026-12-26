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

MVP code built (build-order steps 1-6): descriptor wallet, policy
engine, PSBT build/sign/finalize, Esplora client, CLI, offline tests.
Setup ceremony and live testnet acceptance not yet run — no real keys
generated, nothing funded. See [docs/design.md](docs/design.md) and
[docs/build.md](docs/build.md).

## Usage

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests -q          # offline tests
.venv/bin/python src/cli.py init-wallet \
  --user-fingerprint <fp> --user-xpub <tpub> \
  --agent-fingerprint <fp> --agent-xpub <tpub> \
  --recovery-fingerprint <fp> --recovery-xpub <tpub>
cp config.example.toml config.toml           # fill in xpubs + policy
.venv/bin/python src/cli.py address --index 0
.venv/bin/python src/cli.py balance
.venv/bin/python src/cli.py policy show
.venv/bin/python src/cli.py build-spend --to <tb1...> --sats 50000
.venv/bin/python src/cli.py sign-agent --psbt spend.psbt \
  --approved-psbt-sha256 <hash from build-spend summary>
.venv/bin/python src/cli.py finalize --psbt signed.psbt
.venv/bin/python src/cli.py broadcast --tx <hex>
.venv/bin/python src/cli.py status --txid <txid>
```

All commands print JSON. Testnet only; `init-keys` is a ceremony step
requiring the owner present and is intentionally not automated here.

## License

MIT
