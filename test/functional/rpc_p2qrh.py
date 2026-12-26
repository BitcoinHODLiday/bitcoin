#!/usr/bin/env python3
# Copyright (c) 2024-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end BIP-360 P2MR (SegWit v2, bcrt1z...) funding and script-path spending test.

Replaces the obsolete witness-v3 P2QRH stub that swallowed RPC errors without assertions.
"""

import hashlib

from test_framework.address import program_to_witness
from test_framework.key import ECKey, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_string,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_CHECKSIG,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
)
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version & 0xFE]) + ser_string(script))


def tapbranch_hash(left: bytes, right: bytes) -> bytes:
    return tagged_hash("TapBranch", left + right if left < right else right + left)


class TestP2MR(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txindex"]]

    def run_test(self):
        node = self.nodes[0]

        # Build a two-leaf BIP-360 P2MR script tree (SegWit v2, bcrt1z...)
        privkey_0 = ECKey()
        privkey_0.set((1).to_bytes(32, "big"), True)
        xonly_pk_0, _ = compute_xonly_pubkey(privkey_0.get_bytes())

        privkey_1 = ECKey()
        privkey_1.set((2).to_bytes(32, "big"), True)
        xonly_pk_1, _ = compute_xonly_pubkey(privkey_1.get_bytes())

        leaf_script_0 = CScript([xonly_pk_0, OP_CHECKSIG])
        leaf_script_1 = CScript([xonly_pk_1, OP_CHECKSIG])

        leaf_hash_0 = tapleaf_hash(leaf_script_0)
        leaf_hash_1 = tapleaf_hash(leaf_script_1)
        merkle_root = tapbranch_hash(leaf_hash_0, leaf_hash_1)

        # BIP-360 control block for leaf 0: [leaf_version | 1] || sibling_hash (33 bytes)
        control_block_0 = bytes([LEAF_VERSION_TAPSCRIPT | 1]) + leaf_hash_1
        assert_equal(len(control_block_0), 33)

        p2mr_spk = program_to_witness_script(2, merkle_root)
        p2mr_addr = program_to_witness(2, merkle_root, main=False)
        assert p2mr_addr.startswith("bcrt1z"), f"Expected bcrt1z P2MR address, got {p2mr_addr}"

        # Verify validateaddress recognizes SegWit v2 Bech32m P2MR address
        val = node.validateaddress(p2mr_addr)
        assert_equal(val["isvalid"], True)
        assert_equal(val["iswitness"], True)
        assert_equal(val["witness_version"], 2)
        assert_equal(val["witness_program"], merkle_root.hex())
        assert_equal(val["scriptPubKey"], p2mr_spk.hex())

        # Mine 1 coinbase block to the P2MR address and mature it (100 confirmations)
        funding_block_hash = self.generatetoaddress(node, 1, p2mr_addr)[0]
        funding_block = node.getblock(funding_block_hash, 2)
        funding_txid = funding_block["tx"][0]["txid"]
        funding_amount_sats = int(round(funding_block["tx"][0]["vout"][0]["value"] * COIN))
        assert_equal(funding_block["tx"][0]["vout"][0]["scriptPubKey"]["hex"], p2mr_spk.hex())

        # Mature the coinbase output
        burn_addr = program_to_witness(1, bytes([1] * 32), main=False)
        self.generatetoaddress(node, 100, burn_addr)

        # Confirm scantxoutset finds the P2MR UTXO
        scan = node.scantxoutset("start", [f"addr({p2mr_addr})"])
        assert_equal(scan["success"], True)
        assert_equal(len(scan["unspents"]), 1)
        assert_equal(scan["unspents"][0]["txid"], funding_txid)

        # Construct spending transaction from the P2MR UTXO
        fee_sats = 1000
        spend_tx = CTransaction()
        spend_tx.version = 2
        spend_tx.vin = [CTxIn(COutPoint(int(funding_txid, 16), 0))]
        spend_tx.vout = [CTxOut(funding_amount_sats - fee_sats, program_to_witness_script(1, bytes([2] * 32)))]

        prevout = CTxOut(funding_amount_sats, p2mr_spk)
        sighash = TaprootSignatureHash(
            spend_tx,
            [prevout],
            SIGHASH_DEFAULT,
            input_index=0,
            scriptpath=True,
            leaf_script=leaf_script_0,
            codeseparator_pos=0xFFFFFFFF,
        )
        sig = sign_schnorr(privkey_0.get_bytes(), sighash)

        # Negative test 1: control block parity bit 0 (0xc0) must be rejected per BIP-360
        bad_parity_cb = bytes([LEAF_VERSION_TAPSCRIPT]) + leaf_hash_1
        spend_tx.wit.vtxinwit = [CTxInWitness()]
        spend_tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf_script_0, bad_parity_cb]
        res_bad_parity = node.testmempoolaccept([spend_tx.serialize().hex()])[0]
        assert_equal(res_bad_parity["allowed"], False)

        # Negative test 2: tampered Merkle path must be rejected
        bad_path_cb = bytes([LEAF_VERSION_TAPSCRIPT | 1]) + bytes([leaf_hash_1[0] ^ 0xFF]) + leaf_hash_1[1:]
        spend_tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf_script_0, bad_path_cb]
        res_bad_path = node.testmempoolaccept([spend_tx.serialize().hex()])[0]
        assert_equal(res_bad_path["allowed"], False)

        # Negative test 3: tampered Schnorr signature must be rejected
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        spend_tx.wit.vtxinwit[0].scriptWitness.stack = [bad_sig, leaf_script_0, control_block_0]
        res_bad_sig = node.testmempoolaccept([spend_tx.serialize().hex()])[0]
        assert_equal(res_bad_sig["allowed"], False)

        # Positive test: valid P2MR script-path spend must be accepted and mined
        spend_tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf_script_0, control_block_0]
        spend_hex = spend_tx.serialize().hex()
        res_valid = node.testmempoolaccept([spend_hex])[0]
        assert_equal(res_valid["allowed"], True)

        spend_txid = node.sendrawtransaction(spend_hex)
        assert_equal(spend_txid, res_valid["txid"])

        confirm_block_hash = self.generatetoaddress(node, 1, burn_addr)[0]
        tx_info = node.getrawtransaction(spend_txid, True)
        assert_equal(tx_info["blockhash"], confirm_block_hash)
        assert_equal(tx_info["confirmations"], 1)


if __name__ == "__main__":
    TestP2MR(__file__).main()
