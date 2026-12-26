"""Key generation and BIP48 account derivation (testnet-first).

Ceremony code lives here but is NOT run by the MVP build: no real
user/recovery keys are generated until Are runs the setup ceremony.
Tests use published throwaway test-vector mnemonics only.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from bip_utils import (
    Bip32Slip10Secp256k1,
    Bip39MnemonicGenerator,
    Bip39SeedGenerator,
    Bip39WordsNum,
)

from btcutil import b58check_decode, b58check_encode

# Extended-key version bytes
_VERSIONS = {
    ("testnet", "public"): bytes.fromhex("043587cf"),   # tpub
    ("testnet", "private"): bytes.fromhex("04358394"),  # tprv
    ("mainnet", "public"): bytes.fromhex("0488b21e"),   # xpub
    ("mainnet", "private"): bytes.fromhex("0488ade4"),  # xprv
}


def _reversion(extended: str, network: str, kind: str) -> str:
    payload = b58check_decode(extended)
    return b58check_encode(_VERSIONS[(network, kind)] + payload[4:])


@dataclass
class AccountKey:
    network: str
    fingerprint: str          # master fingerprint, 8 hex chars
    account_xpub: str         # tpub/xpub at m/48'/coin'/0'/2'
    account_xprv: str | None  # only when derived from a mnemonic we hold
    path: str

    def descriptor_key(self, change: int = 0) -> str:
        coin = 1 if self.network == "testnet" else 0
        return (
            f"[{self.fingerprint}/48'/{coin}'/0'/2']"
            f"{self.account_xpub}/{change}/*"
        )


def account_from_mnemonic(mnemonic: str, network: str = "testnet") -> AccountKey:
    seed = Bip39SeedGenerator(mnemonic).Generate()
    master = Bip32Slip10Secp256k1.FromSeed(seed)
    coin = 1 if network == "testnet" else 0
    path = f"m/48'/{coin}'/0'/2'"
    acct = master.DerivePath(path)
    return AccountKey(
        network=network,
        fingerprint=master.FingerPrint().ToHex(),
        account_xpub=_reversion(acct.PublicKey().ToExtended(), network, "public"),
        account_xprv=_reversion(acct.PrivateKey().ToExtended(), network, "private"),
        path=path,
    )


def generate_mnemonic() -> str:
    """24-word mnemonic. Ceremony use only; never log the result."""
    return Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_24).ToStr()


def _for_bip_utils(extended: str, kind: str) -> str:
    # bip-utils defaults to mainnet version bytes; normalize tpub/tprv.
    return _reversion(extended, "mainnet", kind)


def derive_child_pubkey(account_xpub: str, change: int, index: int) -> bytes:
    ctx = Bip32Slip10Secp256k1.FromExtendedKey(
        _for_bip_utils(account_xpub, "public"))
    child = ctx.DerivePath(f"{change}/{index}")
    return child.PublicKey().RawCompressed().ToBytes()


def derive_child_privkey(account_xprv: str, change: int, index: int) -> bytes:
    ctx = Bip32Slip10Secp256k1.FromExtendedKey(
        _for_bip_utils(account_xprv, "private"))
    child = ctx.DerivePath(f"{change}/{index}")
    return child.PrivateKey().Raw().ToBytes()


def save_agent_seed(mnemonic: str, path: Path) -> None:
    """Write agent seed with mode 600 in a mode-700 directory."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(mnemonic + "\n")


def load_agent_seed(path: Path) -> str:
    mode = path.stat().st_mode & 0o777
    if mode != 0o600:
        raise PermissionError(f"agent seed file mode is {oct(mode)}, expected 0o600")
    return path.read_text().strip()


def encrypt_backup(payload: dict, passphrase: str, out_path: Path) -> None:
    """AES-256-CBC + PBKDF2 (600k) via openssl, matching existing backups.

    Passphrase is passed on fd 3, never in argv, logs, or the repo.
    """
    plaintext = json.dumps(payload, indent=2).encode()
    r_fd, w_fd = os.pipe()
    os.write(w_fd, passphrase.encode() + b"\n")
    os.close(w_fd)
    try:
        proc = subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000",
             "-salt", "-pass", "fd:3"],
            input=plaintext, capture_output=True, pass_fds=(r_fd,),
        )
    finally:
        os.close(r_fd)
    if proc.returncode != 0:
        raise RuntimeError("openssl encryption failed")
    out_path.write_bytes(proc.stdout)
