"""2-of-3 P2WSH sortedmulti descriptor wallet (watch-only derivation)."""
from __future__ import annotations

from dataclasses import dataclass

from btcutil import p2wsh_address, with_checksum
from keys import AccountKey, derive_child_pubkey


@dataclass
class MultisigWallet:
    network: str
    accounts: list[AccountKey]  # exactly 3: user, agent, recovery
    threshold: int = 2

    def __post_init__(self):
        if len(self.accounts) != 3:
            raise ValueError("MVP wallet requires exactly 3 account keys")
        if self.threshold != 2:
            raise ValueError("MVP wallet is 2-of-3")

    def descriptor(self, change: int = 0) -> str:
        keys = ",".join(a.descriptor_key(change) for a in self.accounts)
        return with_checksum(f"wsh(sortedmulti(2,{keys}))")

    def pubkeys(self, change: int, index: int) -> list[bytes]:
        """Child pubkeys sorted lexicographically (sortedmulti / BIP67)."""
        pubs = [derive_child_pubkey(a.account_xpub, change, index)
                for a in self.accounts]
        return sorted(pubs)

    def witness_script(self, change: int = 0, index: int = 0) -> bytes:
        pubs = self.pubkeys(change, index)
        script = bytes([0x52])  # OP_2
        for pub in pubs:
            script += bytes([len(pub)]) + pub
        script += bytes([0x53, 0xAE])  # OP_3 OP_CHECKMULTISIG
        return script

    def address(self, change: int = 0, index: int = 0) -> str:
        return p2wsh_address(self.witness_script(change, index), self.network)

    def scriptpubkey(self, change: int = 0, index: int = 0) -> bytes:
        from btcutil import sha256
        prog = sha256(self.witness_script(change, index))
        return bytes([0x00, len(prog)]) + prog
