"""CLI surface (build.md §7). All commands print JSON to stdout.

Ceremony commands (init-keys) exist but are not run by the MVP build.
No command prints a seed or private key.
"""
from __future__ import annotations

import argparse
import json
import sys
import tomllib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from btcutil import validate_address  # noqa: E402
from esplora import EsploraClient  # noqa: E402
from keys import AccountKey, account_from_mnemonic, load_agent_seed  # noqa: E402
from policy import Policy, check, load_history, window_usage  # noqa: E402
from psbt_flow import (  # noqa: E402
    Psbt, Utxo, build_spend, finalize_psbt, sign_psbt,
)
from wallet import MultisigWallet  # noqa: E402


def _load_config(path: str) -> dict:
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def _wallet_from_config(cfg: dict) -> MultisigWallet:
    accounts = []
    for role in ("user", "agent", "recovery"):
        accounts.append(AccountKey(
            network=cfg.get("network", "testnet"),
            fingerprint=cfg["keys"][f"{role}_fingerprint"],
            account_xpub=cfg["keys"][f"{role}_xpub"],
            account_xprv=None,
            path="m/48'/1'/0'/2'",
        ))
    return MultisigWallet(network=cfg.get("network", "testnet"),
                          accounts=accounts)


def _policy_from_config(cfg: dict) -> Policy:
    p = cfg["policy"]
    expires = p.get("expires_at")
    return Policy(
        max_per_tx_sats=int(p["max_per_tx_sats"]),
        max_per_window_sats=int(p["max_per_window_sats"]),
        window_seconds=int(p.get("window_seconds", 86400)),
        allowlist=list(p.get("allowlist", [])),
        expires_at=datetime.fromisoformat(expires) if expires else None,
        approval_mode=bool(p.get("approval_mode", True)),
    )


def _emit(obj) -> int:
    print(json.dumps(obj, indent=2, default=str))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="btc-agent-wallet")
    parser.add_argument("--config", default="config.toml")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-keys", help="CEREMONY ONLY: generate agent+recovery")
    p = sub.add_parser("init-wallet"); p.add_argument("--user-xpub", required=True)
    p.add_argument("--agent-xpub", required=True)
    p.add_argument("--recovery-xpub", required=True)
    p.add_argument("--user-fingerprint", required=True)
    p.add_argument("--agent-fingerprint", required=True)
    p.add_argument("--recovery-fingerprint", required=True)
    p = sub.add_parser("address"); p.add_argument("--index", type=int, default=0)
    p.add_argument("--change", type=int, default=0)
    sub.add_parser("balance")
    p = sub.add_parser("build-spend")
    p.add_argument("--to", required=True); p.add_argument("--sats", type=int, required=True)
    p.add_argument("--fee-rate", type=float, default=None)
    p = sub.add_parser("sign-agent"); p.add_argument("--psbt", required=True)
    p.add_argument("--approved-psbt-sha256", required=True,
                   help="hash shown at chat approval; must match the PSBT")
    p = sub.add_parser("finalize"); p.add_argument("--psbt", required=True)
    p = sub.add_parser("broadcast"); p.add_argument("--tx", required=True)
    p = sub.add_parser("status"); p.add_argument("--txid", required=True)
    p = sub.add_parser("policy"); p.add_argument("action", choices=["show"])

    args = parser.parse_args(argv)

    if args.cmd == "init-keys":
        print(json.dumps({"error": "init-keys is a ceremony step and "
                          "requires Are present; not run in MVP build"}))
        return 2

    if args.cmd == "init-wallet":
        accounts = [
            AccountKey("testnet", args.user_fingerprint, args.user_xpub, None, ""),
            AccountKey("testnet", args.agent_fingerprint, args.agent_xpub, None, ""),
            AccountKey("testnet", args.recovery_fingerprint, args.recovery_xpub, None, ""),
        ]
        wallet = MultisigWallet("testnet", accounts)
        return _emit({
            "descriptor_external": wallet.descriptor(0),
            "descriptor_internal": wallet.descriptor(1),
            "first_receive_address": wallet.address(0, 0),
        })

    cfg = _load_config(args.config)
    wallet = _wallet_from_config(cfg)
    esplora = EsploraClient(cfg.get("esplora_url",
                                    "https://blockstream.info/testnet/api"))

    if args.cmd == "address":
        return _emit({"address": wallet.address(args.change, args.index),
                      "change": args.change, "index": args.index})

    if args.cmd == "balance":
        gap = int(cfg.get("address_gap", 5))
        addrs = [wallet.address(c, i) for c in (0, 1) for i in range(gap)]
        return _emit(esplora.balance(addrs))

    if args.cmd == "policy":
        policy = _policy_from_config(cfg)
        history = load_history(Path(cfg.get("history_log", "history.jsonl")))
        return _emit({
            "max_per_tx_sats": policy.max_per_tx_sats,
            "max_per_window_sats": policy.max_per_window_sats,
            "window_seconds": policy.window_seconds,
            "window_used_sats": window_usage(
                policy, datetime.now(timezone.utc), history),
            "allowlist": policy.allowlist,
            "expires_at": policy.expires_at,
            "approval_mode": policy.approval_mode,
        })

    if args.cmd == "build-spend":
        if not validate_address(args.to, wallet.network):
            print(json.dumps({"error": "invalid recipient address for network"}))
            return 2
        policy = _policy_from_config(cfg)
        history = load_history(Path(cfg.get("history_log", "history.jsonl")))
        decision = check(policy, args.sats, args.to,
                         datetime.now(timezone.utc), history)
        if not decision.allowed:
            return _emit({"allowed": False, "reason": decision.reason})
        gap = int(cfg.get("address_gap", 5))
        utxos = []
        for change in (0, 1):
            for index in range(gap):
                for u in esplora.address_utxos(wallet.address(change, index)):
                    if u.get("status", {}).get("confirmed"):
                        utxos.append(Utxo(u["txid"], u["vout"], u["value"],
                                          change, index))
        fee_rate = args.fee_rate or esplora.fee_rate(
            cap_sat_vb=float(cfg.get("max_fee_sat_vb", 50)))
        psbt, summary = build_spend(wallet, utxos, args.to, args.sats, fee_rate)
        return _emit({"allowed": True,
                      "requires_approval": decision.requires_approval,
                      "summary": asdict(summary),
                      "psbt_base64": psbt.to_base64()})

    if args.cmd == "sign-agent":
        import hashlib
        raw = Path(args.psbt).read_bytes()
        try:
            psbt = Psbt.from_bytes(raw)
        except ValueError:
            psbt = Psbt.from_base64(raw.decode().strip())
        digest = hashlib.sha256(psbt.serialize()).hexdigest()
        if digest != args.approved_psbt_sha256:
            print(json.dumps({"error": "PSBT hash does not match approved hash"}))
            return 2
        seed = load_agent_seed(Path(cfg["agent_seed_path"]).expanduser())
        account = account_from_mnemonic(seed, wallet.network)
        # MVP spends use change=0/index=0 derivation for the agent key;
        # per-input derivation paths arrive with the signer app.
        from keys import derive_child_privkey
        priv = derive_child_privkey(account.account_xprv, 0, 0)
        signed = sign_psbt(psbt, priv)
        return _emit({"signed_inputs": signed,
                      "psbt_base64": psbt.to_base64()})

    if args.cmd == "finalize":
        raw = Path(args.psbt).read_bytes()
        try:
            psbt = Psbt.from_bytes(raw)
        except ValueError:
            psbt = Psbt.from_base64(raw.decode().strip())
        tx = finalize_psbt(psbt)
        return _emit({"tx_hex": tx.serialize().hex(), "txid": tx.txid,
                      "vsize": tx.vsize})

    if args.cmd == "broadcast":
        return _emit({"txid": esplora.broadcast(args.tx)})

    if args.cmd == "status":
        return _emit(esplora.tx_status(args.txid))

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
