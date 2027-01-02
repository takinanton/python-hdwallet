#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses import ADDRESSES
from hdwallet.cryptocurrencies import (
    Ethereum, RSK
)
from hdwallet.derivations import BIP44Derivation
from hdwallet.exceptions import NetworkError
from hdwallet.hds import (
    BIP32HD, BIP44HD
)
from hdwallet.mnemonics import BIP39Mnemonic


MNEMONIC: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# Test cases of EIP-1191, chain ids 30 and 31:
# https://github.com/ethereum/ERCs/blob/master/ERCS/erc-1191.md
CHECKSUMS: dict = {
    "mainnet": [
        "0x27b1FdB04752BBc536007A920D24ACB045561c26",
        "0x3599689E6292B81B2D85451025146515070129Bb",
        "0x42712D45473476B98452f434E72461577d686318",
        "0x52908400098527886E0F7030069857D2E4169ee7",
        "0x5aaEB6053f3e94c9b9a09f33669435E7ef1bEAeD",
        "0x6549F4939460DE12611948B3F82B88C3C8975323",
        "0x66F9664f97f2B50F62d13EA064982F936de76657",
        "0x8617E340b3D01Fa5f11f306f4090fd50E238070D",
        "0x88021160c5C792225E4E5452585947470010289d",
        "0xD1220A0Cf47c7B9BE7a2e6ba89F429762E7B9adB",
        "0xDBF03B407c01E7CD3cBea99509D93F8Dddc8C6FB",
        "0xDe709F2102306220921060314715629080e2FB77",
        "0xFb6916095cA1Df60bb79ce92cE3EA74c37c5d359"
    ],
    "testnet": [
        "0x27B1FdB04752BbC536007a920D24acB045561C26",
        "0x3599689e6292b81b2D85451025146515070129Bb",
        "0x42712D45473476B98452F434E72461577D686318",
        "0x52908400098527886E0F7030069857D2e4169EE7",
        "0x5aAeb6053F3e94c9b9A09F33669435E7EF1BEaEd",
        "0x6549f4939460dE12611948b3f82b88C3c8975323",
        "0x66f9664F97F2b50f62d13eA064982F936DE76657",
        "0x8617e340b3D01fa5F11f306F4090Fd50e238070d",
        "0x88021160c5C792225E4E5452585947470010289d",
        "0xd1220a0CF47c7B9Be7A2E6Ba89f429762E7b9adB",
        "0xdbF03B407C01E7cd3cbEa99509D93f8dDDc8C6fB",
        "0xDE709F2102306220921060314715629080e2Fb77",
        "0xFb6916095CA1dF60bb79CE92ce3Ea74C37c5D359"
    ]
}


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_rsk_eip_1191_checksum(network):

    for address in CHECKSUMS[network]:
        public_key_hash: str = address[2:].lower()
        rsk_address = ADDRESSES.address("RSK")
        assert rsk_address.checksum_encode(public_key_hash, network_type=network) == address[2:]
        assert rsk_address.decode(address, network_type=network) == public_key_hash


def test_rsk_address_rejects_other_checksums():

    rsk_address = ADDRESSES.address("RSK")
    for invalid in [
        "0x5aAeb6053F3e94c9b9A09F33669435E7EF1BEaEd",  # testnet
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"   # EIP-55
    ]:
        with pytest.raises(ValueError, match="Invalid checksum encode"):
            rsk_address.decode(invalid)
        assert rsk_address.decode(invalid, skip_checksum_encode=True) == invalid[2:].lower()
    with pytest.raises(ValueError):
        rsk_address.decode("0x" + "g" * 40)
    with pytest.raises(NetworkError):
        rsk_address.decode(CHECKSUMS["mainnet"][0], network_type="regtest")


@pytest.mark.parametrize("network, address", [
    ("mainnet", "0x7e5F4552091A69125d5dFCB7b8C2659029395bDf"),
    ("testnet", "0x7E5f4552091a69125D5DfcB7B8C2659029395BDF")
])
def test_rsk_wallet_address(network, address):

    # Private key 1, the same account as 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf on Ethereum
    hdwallet: HDWallet = HDWallet(cryptocurrency=RSK, hd=BIP32HD, network=network).from_private_key(
        private_key="0000000000000000000000000000000000000000000000000000000000000001"
    )
    assert hdwallet.address() == address
    assert ADDRESSES.address("RSK").decode(address, network_type=network) == "7e5f4552091a69125d5dfcb7b8c2659029395bdf"


def test_rsk_wallet_derivation():

    hdwallet: HDWallet = HDWallet(cryptocurrency=RSK, hd=BIP44HD).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    ).from_derivation(derivation=BIP44Derivation(coin_type=RSK.COIN_TYPE))
    ethereum: HDWallet = HDWallet(cryptocurrency=Ethereum, hd=BIP32HD).from_private_key(
        private_key=hdwallet.private_key()
    )
    assert hdwallet.path() == "m/44'/137'/0'/0/0"
    assert hdwallet.address().lower() == ethereum.address().lower()
