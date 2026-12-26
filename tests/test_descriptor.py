"""Descriptor/address derivation with published throwaway test vectors.

These mnemonics are BIP39 specification examples. Never fund them.
"""
from keys import account_from_mnemonic
from wallet import MultisigWallet

MNEMONICS = [
    "abandon " * 11 + "about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
]


def make_wallet():
    return MultisigWallet("testnet",
                          [account_from_mnemonic(m) for m in MNEMONICS])


def test_account_xpubs_stable():
    accts = [account_from_mnemonic(m) for m in MNEMONICS]
    assert [a.fingerprint for a in accts] == ["73c5da0a", "b8688df1", "28645006"]
    assert all(a.account_xpub.startswith("tpub") for a in accts)


def test_descriptor_and_address_stable():
    wallet = make_wallet()
    assert wallet.descriptor(0).endswith("#utskqnkj")
    assert wallet.address(0, 0) == \
        "tb1qr3az57pxl8z7q6d9q7v0fmeaphuwe3z0ghvkjr457ch4vqwmtkasmn0gme"
    assert wallet.address(0, 1) == \
        "tb1qfd7fatk9l5q75yqft27jsn4uehtkl4eyhalgusnccwtcha362ywskv2che"
    assert wallet.address(1, 0).startswith("tb1q")
    assert wallet.address(1, 0) != wallet.address(0, 0)


def test_bdk_cross_check():
    """Independent derivation via BDK must match ours (build.md §4)."""
    from bdkpython import Descriptor, Network
    wallet = make_wallet()
    desc = Descriptor.new_wsh_sortedmulti(
        2, [a.descriptor_key(0) for a in wallet.accounts])
    assert str(desc) == wallet.descriptor(0)
    for index in range(3):
        assert str(desc.derive_address(index, Network.TESTNET)) == \
            wallet.address(0, index)
