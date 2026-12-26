"""Esplora HTTP client (stdlib urllib only)."""
from __future__ import annotations

import json
import urllib.request


class EsploraClient:
    def __init__(self, base_url: str = "https://blockstream.info/testnet/api",
                 timeout: int = 30):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str):
        req = urllib.request.Request(self.base + path,
                                     headers={"User-Agent": "btc-agent-wallet"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = resp.read().decode()
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return body.strip()

    def address_stats(self, address: str) -> dict:
        return self._get(f"/address/{address}")

    def address_utxos(self, address: str) -> list[dict]:
        return self._get(f"/address/{address}/utxo")

    def balance(self, addresses: list[str]) -> dict:
        confirmed = unconfirmed = utxo_count = 0
        for addr in addresses:
            stats = self.address_stats(addr)
            chain = stats["chain_stats"]
            mempool = stats["mempool_stats"]
            confirmed += chain["funded_txo_sum"] - chain["spent_txo_sum"]
            unconfirmed += mempool["funded_txo_sum"] - mempool["spent_txo_sum"]
            utxo_count += len(self.address_utxos(addr))
        return {"confirmed_sats": confirmed,
                "unconfirmed_sats": unconfirmed,
                "utxo_count": utxo_count}

    def fee_estimates(self) -> dict:
        return self._get("/fee-estimates")

    def fee_rate(self, target_blocks: int = 3, cap_sat_vb: float = 50.0) -> float:
        estimates = self.fee_estimates()
        rate = float(estimates.get(str(target_blocks), 1.0))
        return max(1.0, min(rate, cap_sat_vb))

    def broadcast(self, tx_hex: str) -> str:
        req = urllib.request.Request(
            self.base + "/tx", data=tx_hex.encode(), method="POST",
            headers={"Content-Type": "text/plain",
                     "User-Agent": "btc-agent-wallet"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.read().decode().strip()

    def tx_status(self, txid: str) -> dict:
        return self._get(f"/tx/{txid}/status")
