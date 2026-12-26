"""Low-level Bitcoin helpers: base58check, bech32, hashes, scripts.

Pure stdlib. Testnet-first; mainnet helpers exist only for validation.
"""
from __future__ import annotations

import hashlib

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(data)).digest()


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58_ALPHABET.index(ch)
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + sha256(sha256(payload))[:4])


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    payload, checksum = raw[:-4], raw[-4:]
    if sha256(sha256(payload))[:4] != checksum:
        raise ValueError("invalid base58check checksum")
    return payload


def _bech32_polymod(values):
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    data = [witver] + _convertbits(witprog, 8, 5)
    polymod = _bech32_polymod(_hrp_expand(hrp) + data + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def bech32_decode(addr: str):
    """Return (hrp, witness_version, witness_program) or raise ValueError."""
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("mixed-case bech32 address")
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        raise ValueError("invalid bech32 address")
    hrp, data_part = addr[:pos], addr[pos + 1:]
    try:
        data = [BECH32_CHARSET.index(c) for c in data_part]
    except ValueError:
        raise ValueError("invalid bech32 character") from None
    if _bech32_polymod(_hrp_expand(hrp) + data) != 1:
        raise ValueError("invalid bech32 checksum")
    witver = data[0]
    prog = _convertbits(data[1:-6], 5, 8, pad=False)
    if prog is None or not (2 <= len(prog) <= 40):
        raise ValueError("invalid witness program")
    if witver == 0 and len(prog) not in (20, 32):
        raise ValueError("invalid v0 witness program length")
    return hrp, witver, bytes(prog)


def p2wsh_address(witness_script: bytes, network: str = "testnet") -> str:
    hrp = "tb" if network == "testnet" else "bc"
    return bech32_encode(hrp, 0, sha256(witness_script))


def address_to_scriptpubkey(addr: str) -> bytes:
    """Support bech32 v0 (P2WPKH/P2WSH) and base58 P2PKH/P2SH."""
    if addr.lower().startswith(("tb1", "bc1")):
        _hrp, witver, prog = bech32_decode(addr)
        if witver != 0:
            raise ValueError("only witness v0 supported in MVP")
        return bytes([0x00, len(prog)]) + prog
    payload = b58check_decode(addr)
    version, h160 = payload[0], payload[1:]
    if len(h160) != 20:
        raise ValueError("invalid base58 address")
    if version in (0x00, 0x6F):  # P2PKH mainnet/testnet
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    if version in (0x05, 0xC4):  # P2SH mainnet/testnet
        return b"\xa9\x14" + h160 + b"\x87"
    raise ValueError("unsupported address version")


def validate_address(addr: str, network: str = "testnet") -> bool:
    try:
        if addr.lower().startswith(("tb1", "bc1")):
            hrp, _, _ = bech32_decode(addr)
            return hrp == ("tb" if network == "testnet" else "bc")
        payload = b58check_decode(addr)
        versions = (0x6F, 0xC4) if network == "testnet" else (0x00, 0x05)
        return payload[0] in versions and len(payload) == 21
    except Exception:
        return False


# --- BIP380 descriptor checksum ---
_DESC_INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}"
    "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
_DESC_CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _desc_polymod(c: int, val: int) -> int:
    c0 = c >> 35
    c = ((c & 0x7FFFFFFFF) << 5) ^ val
    if c0 & 1:
        c ^= 0xF5DEE51989
    if c0 & 2:
        c ^= 0xA9FDCA3312
    if c0 & 4:
        c ^= 0x1BAB10E32D
    if c0 & 8:
        c ^= 0x3706B1677A
    if c0 & 16:
        c ^= 0x644D626FFD
    return c


def descriptor_checksum(desc: str) -> str:
    c = 1
    cls = 0
    clscount = 0
    for ch in desc:
        pos = _DESC_INPUT_CHARSET.find(ch)
        if pos == -1:
            raise ValueError(f"invalid descriptor character: {ch!r}")
        c = _desc_polymod(c, pos & 31)
        cls = cls * 3 + (pos >> 5)
        clscount += 1
        if clscount == 3:
            c = _desc_polymod(c, cls)
            cls = 0
            clscount = 0
    if clscount:
        c = _desc_polymod(c, cls)
    for _ in range(8):
        c = _desc_polymod(c, 0)
    c ^= 1
    return "".join(
        _DESC_CHECKSUM_CHARSET[(c >> (5 * (7 - i))) & 31] for i in range(8)
    )


def with_checksum(desc: str) -> str:
    return f"{desc}#{descriptor_checksum(desc)}"
