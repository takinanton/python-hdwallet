#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Any, Union
)

from ..eccs import IPublicKey
from ..cryptocurrencies import RSK
from ..crypto import keccak256
from ..exceptions import NetworkError
from ..utils import bytes_to_string
from .ethereum import EthereumAddress


class RSKAddress(EthereumAddress):

    address_prefix: str = RSK.PARAMS.ADDRESS_PREFIX
    chain_ids: dict = {
        "mainnet": RSK.NETWORKS.MAINNET.CHAIN_ID,
        "testnet": RSK.NETWORKS.TESTNET.CHAIN_ID
    }

    @staticmethod
    def name() -> str:
        """
        Return the name associated with the RSK blockchain.

        :return: The name "RSK".
        :rtype: str
        """

        return "RSK"

    @classmethod
    def checksum_encode(cls, address: str, network_type: str = "mainnet") -> str:
        """
        Applies the EIP-1191 (RSKIP-60) checksum, which is EIP-55 with the chain id in the hash.

        :param address: The address without its prefix.
        :type address: str
        :param network_type: The network, "mainnet" or "testnet".
        :type network_type: str

        :return: The address without its prefix in checksum case.
        :rtype: str
        """

        if network_type not in cls.chain_ids:
            raise NetworkError(
                f"Invalid {cls.name()} network type", expected=list(cls.chain_ids), got=network_type
            )
        address_hash: str = bytes_to_string(
            keccak256(f"{cls.chain_ids[network_type]}{cls.address_prefix}{address.lower()}")
        )
        return "".join(
            c.upper() if int(address_hash[i], 16) >= 8 else c.lower() for i, c in enumerate(address)
        )

    @classmethod
    def encode(cls, public_key: Union[bytes, str, IPublicKey], **kwargs: Any) -> str:
        """
        Encodes the given public key into an RSK address.

        :param public_key: The public key to be encoded.
        :type public_key: Union[bytes, str, IPublicKey]
        :param kwargs: Additional keyword arguments, including "network_type" and "skip_checksum_encode".
        :type kwargs: Any

        :return: The encoded RSK address.
        :rtype: str
        """

        address: str = super().encode(public_key, skip_checksum_encode=True)
        if kwargs.get("skip_checksum_encode", False):
            return address
        return cls.address_prefix + cls.checksum_encode(
            address[len(cls.address_prefix):], network_type=kwargs.get("network_type") or "mainnet"
        )

    @classmethod
    def decode(cls, address: str, **kwargs: Any) -> str:
        """
        Decodes the given RSK address into its corresponding public key hash.

        :param address: The RSK address to be decoded.
        :type address: str
        :param kwargs: Additional keyword arguments, including "network_type" and "skip_checksum_encode".
        :type kwargs: Any

        :return: The decoded public key hash.
        :rtype: str
        """

        public_key_hash: str = super().decode(address, skip_checksum_encode=True)
        if not kwargs.get("skip_checksum_encode", False) and address[len(cls.address_prefix):] != cls.checksum_encode(
            public_key_hash, network_type=kwargs.get("network_type") or "mainnet"
        ):
            raise ValueError("Invalid checksum encode")
        return public_key_hash
