"""PSBT (BIP174) build / sign / finalize for 2-of-3 P2WSH spends.

Manual implementation (see build.md changelog): BDK 3.2 installs but
its wallet/PSBT surface is oriented around its own persisted wallet;
for the MVP's file-exchange co-signing flow a small auditable BIP174
implementation is used and cross-checked against BDK descriptor
derivation in tests.
"""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field

from coincurve import PrivateKey

from btcutil import address_to_scriptpubkey, sha256

SIGHASH_ALL = 0x01
PSBT_MAGIC = b"psbt\xff"


# --- transaction primitives ---

@dataclass
class TxIn:
    prev_txid: bytes          # internal byte order
    prev_vout: int
    sequence: int = 0xFFFFFFFD  # RBF
    script_sig: bytes = b""
    witness: list[bytes] = field(default_factory=list)


@dataclass
class TxOut:
    sats: int
    script_pubkey: bytes


@dataclass
class Tx:
    version: int = 2
    inputs: list[TxIn] = field(default_factory=list)
    outputs: list[TxOut] = field(default_factory=list)
    locktime: int = 0

    def serialize(self, with_witness: bool = True) -> bytes:
        use_witness = with_witness and any(i.witness for i in self.inputs)
        out = struct.pack("<i", self.version)
        if use_witness:
            out += b"\x00\x01"
        out += _varint(len(self.inputs))
        for i in self.inputs:
            out += i.prev_txid + struct.pack("<I", i.prev_vout)
            out += _varint(len(i.script_sig)) + i.script_sig
            out += struct.pack("<I", i.sequence)
        out += _varint(len(self.outputs))
        for o in self.outputs:
            out += struct.pack("<q", o.sats)
            out += _varint(len(o.script_pubkey)) + o.script_pubkey
        if use_witness:
            for i in self.inputs:
                out += _varint(len(i.witness))
                for item in i.witness:
                    out += _varint(len(item)) + item
        out += struct.pack("<I", self.locktime)
        return out

    @property
    def txid(self) -> str:
        return sha256(sha256(self.serialize(with_witness=False)))[::-1].hex()

    @property
    def vsize(self) -> int:
        total = len(self.serialize(with_witness=True))
        base = len(self.serialize(with_witness=False))
        return (base * 3 + total + 3) // 4


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _read_varint(data: bytes, off: int) -> tuple[int, int]:
    first = data[off]
    if first < 0xFD:
        return first, off + 1
    if first == 0xFD:
        return struct.unpack_from("<H", data, off + 1)[0], off + 3
    if first == 0xFE:
        return struct.unpack_from("<I", data, off + 1)[0], off + 5
    return struct.unpack_from("<Q", data, off + 1)[0], off + 9


def parse_tx(data: bytes) -> Tx:
    off = 0
    version = struct.unpack_from("<i", data, off)[0]; off += 4
    has_witness = data[off:off + 2] == b"\x00\x01"
    if has_witness:
        off += 2
    n_in, off = _read_varint(data, off)
    inputs = []
    for _ in range(n_in):
        prev_txid = data[off:off + 32]; off += 32
        prev_vout = struct.unpack_from("<I", data, off)[0]; off += 4
        slen, off = _read_varint(data, off)
        script_sig = data[off:off + slen]; off += slen
        sequence = struct.unpack_from("<I", data, off)[0]; off += 4
        inputs.append(TxIn(prev_txid, prev_vout, sequence, script_sig))
    n_out, off = _read_varint(data, off)
    outputs = []
    for _ in range(n_out):
        sats = struct.unpack_from("<q", data, off)[0]; off += 8
        slen, off = _read_varint(data, off)
        spk = data[off:off + slen]; off += slen
        outputs.append(TxOut(sats, spk))
    if has_witness:
        for inp in inputs:
            n_items, off = _read_varint(data, off)
            for _ in range(n_items):
                ilen, off = _read_varint(data, off)
                inp.witness.append(data[off:off + ilen]); off += ilen
    locktime = struct.unpack_from("<I", data, off)[0]
    return Tx(version, inputs, outputs, locktime)


# --- PSBT ---

@dataclass
class PsbtInput:
    witness_utxo: TxOut | None = None
    witness_script: bytes | None = None
    partial_sigs: dict[bytes, bytes] = field(default_factory=dict)  # pubkey -> sig
    bip32_derivations: dict[bytes, bytes] = field(default_factory=dict)
    final_witness: list[bytes] | None = None


@dataclass
class Psbt:
    tx: Tx
    inputs: list[PsbtInput]
    outputs: list[dict] = field(default_factory=list)

    def serialize(self) -> bytes:
        out = PSBT_MAGIC
        out += _kv(b"\x00", self.tx.serialize(with_witness=False))
        out += b"\x00"
        for inp in self.inputs:
            if inp.witness_utxo is not None:
                val = struct.pack("<q", inp.witness_utxo.sats)
                val += _varint(len(inp.witness_utxo.script_pubkey))
                val += inp.witness_utxo.script_pubkey
                out += _kv(b"\x01", val)
            if inp.witness_script is not None:
                out += _kv(b"\x05", inp.witness_script)
            for pub, sig in inp.partial_sigs.items():
                out += _kv(b"\x02" + pub, sig)
            for pub, deriv in inp.bip32_derivations.items():
                out += _kv(b"\x06" + pub, deriv)
            if inp.final_witness is not None:
                val = _varint(len(inp.final_witness))
                for item in inp.final_witness:
                    val += _varint(len(item)) + item
                out += _kv(b"\x08", val)
            out += b"\x00"
        for _ in self.tx.outputs:
            out += b"\x00"
        return out

    def to_base64(self) -> str:
        return base64.b64encode(self.serialize()).decode()

    @classmethod
    def from_bytes(cls, data: bytes) -> "Psbt":
        if not data.startswith(PSBT_MAGIC):
            raise ValueError("not a PSBT")
        off = len(PSBT_MAGIC)
        tx = None
        # global map
        while data[off] != 0:
            key, val, off = _read_kv(data, off)
            if key == b"\x00":
                tx = parse_tx(val)
        off += 1
        if tx is None:
            raise ValueError("PSBT missing unsigned tx")
        inputs = []
        for _ in tx.inputs:
            inp = PsbtInput()
            while data[off] != 0:
                key, val, off = _read_kv(data, off)
                if key == b"\x01":
                    sats = struct.unpack_from("<q", val, 0)[0]
                    slen, o2 = _read_varint(val, 8)
                    inp.witness_utxo = TxOut(sats, val[o2:o2 + slen])
                elif key == b"\x05":
                    inp.witness_script = val
                elif key[0] == 0x02:
                    inp.partial_sigs[key[1:]] = val
                elif key[0] == 0x06:
                    inp.bip32_derivations[key[1:]] = val
                elif key == b"\x08":
                    items, o2 = [], 0
                    n, o2 = _read_varint(val, o2)
                    for _i in range(n):
                        ilen, o2 = _read_varint(val, o2)
                        items.append(val[o2:o2 + ilen]); o2 += ilen
                    inp.final_witness = items
            off += 1
            inputs.append(inp)
        return cls(tx=tx, inputs=inputs)

    @classmethod
    def from_base64(cls, s: str) -> "Psbt":
        return cls.from_bytes(base64.b64decode(s))


def _kv(key: bytes, val: bytes) -> bytes:
    return _varint(len(key)) + key + _varint(len(val)) + val


def _read_kv(data: bytes, off: int):
    klen, off = _read_varint(data, off)
    key = data[off:off + klen]; off += klen
    vlen, off = _read_varint(data, off)
    val = data[off:off + vlen]; off += vlen
    return key, val, off


# --- sighash (BIP143) and signing ---

def sighash_bip143(tx: Tx, idx: int, script_code: bytes, sats: int) -> bytes:
    def dsha(b: bytes) -> bytes:
        return sha256(sha256(b))
    hash_prevouts = dsha(b"".join(
        i.prev_txid + struct.pack("<I", i.prev_vout) for i in tx.inputs))
    hash_sequence = dsha(b"".join(
        struct.pack("<I", i.sequence) for i in tx.inputs))
    hash_outputs = dsha(b"".join(
        struct.pack("<q", o.sats) + _varint(len(o.script_pubkey)) + o.script_pubkey
        for o in tx.outputs))
    inp = tx.inputs[idx]
    preimage = (
        struct.pack("<i", tx.version)
        + hash_prevouts + hash_sequence
        + inp.prev_txid + struct.pack("<I", inp.prev_vout)
        + _varint(len(script_code)) + script_code
        + struct.pack("<q", sats)
        + struct.pack("<I", inp.sequence)
        + hash_outputs
        + struct.pack("<I", tx.locktime)
        + struct.pack("<I", SIGHASH_ALL)
    )
    return dsha(preimage)


def sign_psbt(psbt: Psbt, privkey: bytes) -> int:
    """Add partial signatures for inputs whose script contains our pubkey.

    Returns number of inputs signed. Raises if the key matches no input.
    """
    key = PrivateKey(privkey)
    pub = key.public_key.format(compressed=True)
    signed = 0
    for idx, inp in enumerate(psbt.inputs):
        if inp.witness_script is None or inp.witness_utxo is None:
            continue
        if pub not in inp.witness_script:
            continue
        digest = sighash_bip143(psbt.tx, idx, inp.witness_script,
                                 inp.witness_utxo.sats)
        sig = key.sign(digest, hasher=None) + bytes([SIGHASH_ALL])
        inp.partial_sigs[pub] = sig
        signed += 1
    if signed == 0:
        raise ValueError("private key does not match any PSBT input")
    return signed


def _script_pubkeys(witness_script: bytes) -> list[bytes]:
    pubs, off = [], 1
    while witness_script[off] == 33:
        pubs.append(witness_script[off + 1:off + 34])
        off += 34
    return pubs


def finalize_psbt(psbt: Psbt, threshold: int = 2) -> Tx:
    """Build final witness stacks. Fails if any input lacks threshold sigs."""
    tx = parse_tx(psbt.tx.serialize(with_witness=False))
    for idx, inp in enumerate(psbt.inputs):
        pubs = _script_pubkeys(inp.witness_script or b"")
        sigs = [inp.partial_sigs[p] for p in pubs if p in inp.partial_sigs]
        if len(sigs) < threshold:
            raise ValueError(
                f"input {idx} has {len(sigs)} signature(s), "
                f"needs {threshold}")
        # CHECKMULTISIG dummy element + sigs in script pubkey order
        tx.inputs[idx].witness = [b""] + sigs[:threshold] + [inp.witness_script]
        inp.final_witness = tx.inputs[idx].witness
    return tx


# --- spend construction ---

@dataclass
class Utxo:
    txid: str          # display hex
    vout: int
    sats: int
    change: int = 0
    index: int = 0


@dataclass
class SpendSummary:
    recipient: str
    sats: int
    fee_sats: int
    fee_rate_sat_vb: float
    change_sats: int
    inputs: int
    psbt_sha256: str


def estimate_vsize(n_inputs: int, n_outputs: int) -> int:
    # P2WSH 2-of-3 input ~ 105 vB witness-weighted; output ~31-43 vB.
    return 11 + n_inputs * 105 + n_outputs * 43


def build_spend(wallet, utxos: list[Utxo], recipient: str, sats: int,
                fee_rate_sat_vb: float, change_index: int = 0):
    """Coin-select (largest first), build unsigned PSBT + summary."""
    if sats <= 0:
        raise ValueError("amount must be positive")
    selected, total = [], 0
    for utxo in sorted(utxos, key=lambda u: -u.sats):
        selected.append(utxo)
        total += utxo.sats
        fee = int(estimate_vsize(len(selected), 2) * fee_rate_sat_vb)
        if total >= sats + fee:
            break
    fee = int(estimate_vsize(len(selected), 2) * fee_rate_sat_vb)
    if total < sats + fee:
        raise ValueError(
            f"insufficient funds: have {total}, need {sats + fee} sats")
    change = total - sats - fee
    outputs = [TxOut(sats, address_to_scriptpubkey(recipient))]
    if change >= 546:  # dust threshold
        outputs.append(TxOut(change, wallet.scriptpubkey(1, change_index)))
    else:
        fee += change
        change = 0
    tx = Tx(inputs=[TxIn(bytes.fromhex(u.txid)[::-1], u.vout)
                    for u in selected],
            outputs=outputs)
    inputs = []
    for u in selected:
        inputs.append(PsbtInput(
            witness_utxo=TxOut(u.sats, wallet.scriptpubkey(u.change, u.index)),
            witness_script=wallet.witness_script(u.change, u.index),
        ))
    psbt = Psbt(tx=tx, inputs=inputs)
    summary = SpendSummary(
        recipient=recipient, sats=sats, fee_sats=fee,
        fee_rate_sat_vb=fee_rate_sat_vb, change_sats=change,
        inputs=len(selected),
        psbt_sha256=hashlib.sha256(psbt.serialize()).hexdigest(),
    )
    return psbt, summary
