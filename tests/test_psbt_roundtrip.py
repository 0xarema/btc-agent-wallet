"""PSBT roundtrip with throwaway test-vector keys (never fund)."""
import pytest
from coincurve import PublicKey

from keys import account_from_mnemonic, derive_child_privkey
from psbt_flow import (
    Psbt, Utxo, build_spend, finalize_psbt, parse_tx, sighash_bip143,
    sign_psbt,
)
from tests.test_descriptor import MNEMONICS, make_wallet

RECIPIENT = "tb1qfd7fatk9l5q75yqft27jsn4uehtkl4eyhalgusnccwtcha362ywskv2che"
FAKE_TXID = "11" * 32


def make_psbt():
    wallet = make_wallet()
    utxos = [Utxo(FAKE_TXID, 0, 500_000, change=0, index=0)]
    psbt, summary = build_spend(wallet, utxos, RECIPIENT, 100_000, 2.0)
    return wallet, psbt, summary


def privkey(i):
    acct = account_from_mnemonic(MNEMONICS[i])
    return derive_child_privkey(acct.account_xprv, 0, 0)


def test_build_spend_summary_and_psbt_serialization():
    _wallet, psbt, summary = make_psbt()
    assert summary.sats == 100_000
    assert summary.fee_sats > 0
    assert summary.change_sats == 500_000 - 100_000 - summary.fee_sats
    restored = Psbt.from_base64(psbt.to_base64())
    assert restored.serialize() == psbt.serialize()
    assert restored.inputs[0].witness_utxo.sats == 500_000


def test_one_signature_cannot_finalize():
    _wallet, psbt, _summary = make_psbt()
    assert sign_psbt(psbt, privkey(1)) == 1  # agent alone
    with pytest.raises(ValueError, match="needs 2"):
        finalize_psbt(psbt)


def test_two_signatures_finalize_and_verify():
    _wallet, psbt, _summary = make_psbt()
    sign_psbt(psbt, privkey(0))  # user
    # PSBT exchange: serialize, restore, then agent signs.
    psbt = Psbt.from_base64(psbt.to_base64())
    sign_psbt(psbt, privkey(1))  # agent
    tx = finalize_psbt(psbt)
    assert tx.txid and len(tx.serialize()) > 100
    witness = tx.inputs[0].witness
    assert witness[0] == b""               # CHECKMULTISIG dummy
    assert len(witness) == 4               # dummy + 2 sigs + script
    # Verify both signatures against BIP143 sighash.
    digest = sighash_bip143(psbt.tx, 0, psbt.inputs[0].witness_script, 500_000)
    for pub, sig in psbt.inputs[0].partial_sigs.items():
        assert sig[-1] == 0x01             # SIGHASH_ALL
        assert PublicKey(pub).verify(sig[:-1], digest, hasher=None)
    # Final tx parses back.
    assert parse_tx(tx.serialize()).txid == tx.txid


def test_recovery_path_user_plus_recovery():
    _wallet, psbt, _summary = make_psbt()
    sign_psbt(psbt, privkey(0))  # user
    sign_psbt(psbt, privkey(2))  # recovery, no agent
    tx = finalize_psbt(psbt)
    assert tx.txid


def test_wrong_key_rejected():
    _wallet, psbt, _summary = make_psbt()
    with pytest.raises(ValueError, match="does not match"):
        sign_psbt(psbt, bytes(range(1, 33)))


def test_insufficient_funds():
    wallet = make_wallet()
    with pytest.raises(ValueError, match="insufficient"):
        build_spend(wallet, [Utxo(FAKE_TXID, 0, 1_000)], RECIPIENT, 100_000, 2.0)
