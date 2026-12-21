//! # Address to Descriptor safe conversions.
//!
//! This module implements conversions between [`Address`] and [`Descriptor`].
//!
//! Note you need to use the `address` feature.

use bitcoin::{
    address::AddressData,
    hashes::{hash160::Hash as Hash160, sha256::Hash as Hash256, Hash as _},
    key::{TapTweak, TweakedPublicKey},
    script::PushBytes,
    Address, Network, PubkeyHash, ScriptBuf, ScriptHash, TapNodeHash, WPubkeyHash, WScriptHash,
    WitnessProgram, WitnessVersion, XOnlyPublicKey,
};
use secp256k1::SECP256K1;

use crate::{
    descriptor::{
        P2A_PROGRAM_BYTES, P2PKH_LEN, P2SH_LEN, P2TR_LEN, P2TR_TYPE_TAG, P2WPKH_LEN,
        P2WPKH_P2WSH_TYPE_TAG, P2WSH_LEN,
    },
    Descriptor, DescriptorError,
    DescriptorType::*,
};

impl Descriptor {
    /// Converts the [`Descriptor`] to a Bitcoin [`Address`], given a [`Network`].
    pub fn to_address(&self, network: Network) -> Result<Address, DescriptorError> {
        match self.type_tag() {
            OpReturn => Err(DescriptorError::InvalidAddressConversion(OpReturn)),
            P2pkh => {
                let bytes = self.to_fixed_payload_bytes::<P2PKH_LEN>();
                let hash = Hash160::from_bytes_ref(&bytes);
                let address = Address::p2pkh(*hash, network);
                Ok(address)
            }
            P2sh => {
                let bytes = self.to_fixed_payload_bytes::<P2SH_LEN>();
                let hash = Hash160::from_bytes_ref(&bytes);
                let script_hash = ScriptHash::from_raw_hash(*hash);
                let address = Address::p2sh_from_hash(script_hash, network);
                Ok(address)
            }
            P2wpkh => {
                let bytes = self.to_fixed_payload_bytes::<P2WPKH_LEN>();
                // V0 is SegWit 20-byte P2WPKH
                let witness_program = WitnessProgram::new(WitnessVersion::V0, &bytes)?;
                let address = Address::from_witness_program(witness_program, network);
                Ok(address)
            }
            P2wsh => {
                let bytes = self.to_fixed_payload_bytes::<P2WSH_LEN>();
                // V0 is SegWit 32-byte P2WSH
                let witness_program = WitnessProgram::new(WitnessVersion::V0, &bytes)?;
                let address = Address::from_witness_program(witness_program, network);
                Ok(address)
            }
            P2a => {
                // V1 is SegWit 0-byte P2A
                let witness_program = WitnessProgram::p2a();
                let address = Address::from_witness_program(witness_program, network);
                Ok(address)
            }
            P2tr => {
                let bytes = self.to_fixed_payload_bytes::<P2TR_LEN>();
                // V1 is SegWit 32-byte P2TR
                let xonly_pubkey = XOnlyPublicKey::from_slice(&bytes)?;
                // WARN: we are assuming that the X-only public key is already tweaked
                //       and not the internal key.
                //       See [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
                //       for more details.
                let address =
                    Address::p2tr_tweaked(xonly_pubkey.dangerous_assume_tweaked(), network);
                Ok(address)
            }
        }
    }

    /// Converts the [`Descriptor`] to a Bitcoin [`ScriptBuf`].
    ///
    /// This is a standard relay-safe ScriptPubKey for a Bitcoin output.
    pub fn to_script(&self) -> ScriptBuf {
        let type_tag = self.type_tag();
        match type_tag {
            OpReturn => {
                let payload = self.payload();
                let push_bytes = <&PushBytes>::try_from(payload)
                    .expect("payload length validated on construction");
                let script = ScriptBuf::new_op_return(push_bytes);
                assert!(script.is_op_return());
                script
            }
            P2pkh => {
                let bytes = self.to_fixed_payload_bytes::<P2PKH_LEN>();
                let hash = Hash160::from_bytes_ref(&bytes);
                let pubkey_hash = PubkeyHash::from_raw_hash(*hash);
                ScriptBuf::new_p2pkh(&pubkey_hash)
            }
            P2sh => {
                let bytes = self.to_fixed_payload_bytes::<P2SH_LEN>();
                let hash = Hash160::from_bytes_ref(&bytes);
                let script_hash = ScriptHash::from_raw_hash(*hash);
                ScriptBuf::new_p2sh(&script_hash)
            }
            P2wpkh => {
                let bytes = self.to_fixed_payload_bytes::<P2WPKH_LEN>();
                let hash = Hash160::from_bytes_ref(&bytes);
                let wpubkey_hash = WPubkeyHash::from_raw_hash(*hash);
                ScriptBuf::new_p2wpkh(&wpubkey_hash)
            }
            P2wsh => {
                let bytes = self.to_fixed_payload_bytes::<P2WSH_LEN>();
                let hash = Hash256::from_bytes_ref(&bytes);
                let wscript_hash = WScriptHash::from_raw_hash(*hash);
                ScriptBuf::new_p2wsh(&wscript_hash)
            }
            P2a => ScriptBuf::new_p2a(),
            P2tr => {
                let bytes = self.to_fixed_payload_bytes::<P2TR_LEN>();
                // WARN: we are assuming that the X-only public key is already tweaked
                //       and not the internal key.
                //       See [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
                //       for more details.
                let xonly_pubkey = XOnlyPublicKey::from_slice(&bytes).expect("infallible");
                ScriptBuf::new_p2tr_tweaked(xonly_pubkey.dangerous_assume_tweaked())
            }
        }
    }

    /// Constructs a new P2TR [`Descriptor`] from a Taproot internal key.
    ///
    /// The internal key is tweaked as described in
    /// [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), with the
    /// optional script tree merkle root, and the resulting output key becomes the payload. With no
    /// merkle root this is the key-path-only output of
    /// [BIP 86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki), the address
    /// a BIP 86 wallet derives from this key.
    ///
    /// `From<XOnlyPublicKey>` does not tweak: it takes the key as the output key as is.
    pub fn new_p2tr_from_internal_key(
        internal_key: XOnlyPublicKey,
        merkle_root: Option<TapNodeHash>,
    ) -> Self {
        let (output_key, _parity) = internal_key.tap_tweak(SECP256K1, merkle_root);
        Self::from(output_key)
    }
}

impl TryFrom<Address> for Descriptor {
    type Error = DescriptorError;

    fn try_from(value: Address) -> Result<Self, Self::Error> {
        let address_data = value.to_address_data();
        match address_data {
            // P2PKH
            AddressData::P2pkh { pubkey_hash } => Ok(Descriptor::new_p2pkh(
                &pubkey_hash.as_raw_hash().to_byte_array(),
            )),
            // P2SH
            AddressData::P2sh { script_hash } => Ok(Descriptor::new_p2sh(
                &script_hash.as_raw_hash().to_byte_array(),
            )),
            // SegWit V0/V1
            AddressData::Segwit { witness_program } => match witness_program.version() {
                WitnessVersion::V0 => {
                    let payload = witness_program.program().as_bytes();
                    let payload_len = payload.len();
                    match payload_len {
                        // P2WPKH: 20 bytes
                        20 => {
                            let mut bytes = [0u8; 21];
                            bytes[0] = P2WPKH_P2WSH_TYPE_TAG;
                            bytes[1..].copy_from_slice(payload);
                            Descriptor::from_bytes(&bytes)
                        }
                        // P2WSH: 32 bytes
                        32 => {
                            let mut bytes = [0u8; 33];
                            bytes[0] = P2WPKH_P2WSH_TYPE_TAG;
                            bytes[1..].copy_from_slice(payload);
                            Descriptor::from_bytes(&bytes)
                        }
                        // Non-standard v0 witness program length (consensus-valid per BIP 141)
                        _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                            "v0 witness program with non-standard length {payload_len} (expected 20 or 32)"
                        ))),
                    }
                }
                // V1 is SegWit 2-byte P2A or 32-byte P2TR
                WitnessVersion::V1 => {
                    let payload = witness_program.program().as_bytes();
                    let payload_len = payload.len();
                    match payload_len {
                        // P2A: exactly 2 bytes [0x4e, 0x73] per BIP 433
                        2 if payload == P2A_PROGRAM_BYTES => {
                            let bytes = [P2TR_TYPE_TAG];
                            Descriptor::from_bytes(&bytes)
                        }
                        // Non-P2A 2-byte v1 program (consensus-valid but not P2A)
                        2 => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                            "v1 witness program with 2 bytes but not P2A (expected [0x4e, 0x73], got [{:#04x}, {:#04x}])",
                            payload[0], payload[1]
                        ))),
                        // P2TR: 32 bytes
                        32 => {
                            let x_only_pk = witness_program.program().as_bytes();
                            let mut bytes = [0u8; 33];
                            bytes[0] = P2TR_TYPE_TAG;
                            bytes[1..].copy_from_slice(x_only_pk);
                            Descriptor::from_bytes(&bytes)
                        }
                        // Non-standard v1 witness program length (consensus-valid per BIP 341)
                        _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                            "v1 witness program with non-standard length {payload_len} (expected 2 or 32)"
                        ))),
                    }
                }
                // Future witness versions (v2+) are consensus-valid per BIP 141
                _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                    "witness version {} is not yet supported",
                    witness_program.version().to_num()
                ))),
            },
            // Future AddressData variants
            _ => Err(DescriptorError::UnsupportedWitnessProgram(
                "unknown address type".to_string(),
            )),
        }
    }
}

impl From<PubkeyHash> for Descriptor {
    fn from(pubkey_hash: PubkeyHash) -> Self {
        Descriptor::new_p2pkh(pubkey_hash.as_ref())
    }
}

impl From<ScriptHash> for Descriptor {
    fn from(script_hash: ScriptHash) -> Self {
        Descriptor::new_p2sh(script_hash.as_ref())
    }
}

impl TryFrom<WitnessProgram> for Descriptor {
    type Error = DescriptorError;

    fn try_from(witness_program: WitnessProgram) -> Result<Self, Self::Error> {
        let payload: &[u8] = witness_program.program().as_bytes();
        match witness_program.version() {
            // V0 is SegWit 20-bytes P2WPKH or 32-bytes P2WSH
            WitnessVersion::V0 => {
                let payload_len = payload.len();
                match payload_len {
                    // P2WPKH: 20 bytes
                    P2WPKH_LEN => {
                        let mut bytes = [0u8; 21];
                        bytes[0] = P2WPKH_P2WSH_TYPE_TAG;
                        bytes[1..].copy_from_slice(payload);
                        Descriptor::from_bytes(&bytes)
                    }
                    // P2WSH: 32 bytes
                    P2WSH_LEN => {
                        let mut bytes = [0u8; 33];
                        bytes[0] = P2WPKH_P2WSH_TYPE_TAG;
                        bytes[1..].copy_from_slice(payload);
                        Descriptor::from_bytes(&bytes)
                    }
                    // Non-standard v0 witness program length (consensus-valid per BIP 141)
                    _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                        "v0 witness program with non-standard length {payload_len} (expected 20 or 32)"
                    ))),
                }
            }
            // V1 is SegWit 2-byte P2A or 32-byte P2TR
            WitnessVersion::V1 => {
                let payload_len = payload.len();
                match payload_len {
                    // P2A: exactly 2 bytes [0x4e, 0x73] per BIP 433
                    2 if payload == P2A_PROGRAM_BYTES => {
                        let bytes = [P2TR_TYPE_TAG];
                        Descriptor::from_bytes(&bytes)
                    }
                    // Non-P2A 2-byte v1 program (consensus-valid but not P2A)
                    2 => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                        "v1 witness program with 2 bytes but not P2A (expected [0x4e, 0x73], got [{:#04x}, {:#04x}])",
                        payload[0], payload[1]
                    ))),
                    // P2TR: 32 bytes
                    P2TR_LEN => {
                        let mut bytes = [0u8; 33];
                        bytes[0] = P2TR_TYPE_TAG;
                        bytes[1..].copy_from_slice(payload);
                        Descriptor::from_bytes(&bytes)
                    }
                    // Non-standard v1 witness program length (consensus-valid per BIP 341)
                    _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                        "v1 witness program with non-standard length {payload_len} (expected 2 or 32)"
                    ))),
                }
            }
            // Future witness versions (v2+) are consensus-valid per BIP 141
            _ => Err(DescriptorError::UnsupportedWitnessProgram(format!(
                "witness version {} is not yet supported",
                witness_program.version().to_num()
            ))),
        }
    }
}

/// Uses the X-only public key as the P2TR output key, without any tweak.
///
/// The key must already be the tweaked output key. To build the descriptor from a Taproot internal
/// key, such as a BIP 86 wallet key, use [`Descriptor::new_p2tr_from_internal_key`].
impl From<XOnlyPublicKey> for Descriptor {
    fn from(x_only_pubkey: XOnlyPublicKey) -> Self {
        // NOTE: Guaranteed to have 32 bytes.
        let payload = x_only_pubkey.serialize();
        let mut bytes = [0u8; 33];
        bytes[0] = P2TR_TYPE_TAG;
        bytes[1..].copy_from_slice(&payload);
        Descriptor::from_bytes(&bytes).expect("infallible")
    }
}

impl From<TweakedPublicKey> for Descriptor {
    fn from(tweaked_pubkey: TweakedPublicKey) -> Self {
        // NOTE: Guaranteed to have 32 bytes.
        let payload = tweaked_pubkey.serialize();
        let mut bytes = [0u8; 33];
        bytes[0] = P2TR_TYPE_TAG;
        bytes[1..].copy_from_slice(&payload);
        Descriptor::from_bytes(&bytes).expect("infallible")
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::address::NetworkUnchecked;

    use super::*;

    #[cfg(test)]
    mod proptest_tests {
        use proptest::prelude::*;

        use super::*;
        use crate::descriptor::{DescriptorType, MAX_OP_RETURN_LEN};

        proptest! {
            /// Test that `OP_RETURN` descriptors convert to valid scripts.
            #[test]
            fn op_return_script_property(data in prop::collection::vec(any::<u8>(), 0..=MAX_OP_RETURN_LEN)) {
                if data.len() <= MAX_OP_RETURN_LEN {
                    let mut bytes = vec![0u8; data.len() + 1];
                    bytes[0] = 0; // OP_RETURN type tag
                    bytes[1..].copy_from_slice(&data);

                    let descriptor = Descriptor::from_bytes(&bytes).expect("valid OP_RETURN should parse");
                    let script = descriptor.to_script();
                    assert!(script.is_op_return());
                }
            }

            /// Test that `OP_RETURN` descriptors cannot be converted to addresses.
            #[test]
            fn op_return_address_error_property(data in prop::collection::vec(any::<u8>(), 0..=MAX_OP_RETURN_LEN)) {
                if data.len() <= MAX_OP_RETURN_LEN {
                    let mut bytes = vec![0u8; data.len() + 1];
                    bytes[0] = 0; // OP_RETURN type tag
                    bytes[1..].copy_from_slice(&data);

                    let descriptor = Descriptor::from_bytes(&bytes).expect("valid OP_RETURN should parse");
                    let address_result = descriptor.to_address(Network::Bitcoin);
                    assert!(address_result.is_err());
                    assert_eq!(
                        address_result.err().unwrap(),
                        DescriptorError::InvalidAddressConversion(DescriptorType::OpReturn)
                    );
                }
            }
        }
    }

    #[test]
    fn p2pkh() {
        // P2PKH
        // Using 0x01 (type_tag) and a 20-byte hash
        // Source: transaction 8bae12b5f4c088d940733dcd1455efc6a3a69cf9340e17a981286d3778615684
        // Corresponds to address `1HnhWpkMHMjgt167kvgcPyurMmsCQ2WPgg`
        let address = "1HnhWpkMHMjgt167kvgcPyurMmsCQ2WPgg";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2pkh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2sh() {
        // P2SH
        // Using 0x02 (type_tag) and a 20-byte hash
        // Source: transaction a0f1aaa2fb4582c89e0511df0374a5a2833bf95f7314f4a51b55b7b71e90ce0f
        // Corresponds to address `3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V`
        let address = "3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2sh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2wpkh() {
        // P2WPKH
        // Using 0x03 (type_tag) and a 20-byte hash
        // Source: transaction 7c53ba0f1fc65f021749cac6a9c163e499fcb2e539b08c040802be55c33d32fe
        // Corresponds to address `bc1qvugyzunmnq5y8alrmdrxnsh4gts9p9hmvhyd40`
        let address = "bc1qvugyzunmnq5y8alrmdrxnsh4gts9p9hmvhyd40";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2wpkh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2wsh() {
        // P2WSH
        // Using 0x03 (type_tag) and a 32-byte hash
        // Source: transaction fbf3517516ebdf03358a9ef8eb3569f96ac561c162524e37e9088eb13b228849
        // Corresponds to address `bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65`
        let address = "bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2wsh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2a() {
        // P2A
        // Using 0x04 (type_tag) and a 0-byte hash
        // Source: transaction c054743f0f3ecfac2cf08c40c7dd36fcb38928cf8e07d179693ca2692d041848
        // Corresponds to address `bc1pfeessrawgf`
        let address = "bc1pfeessrawgf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2a);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2tr() {
        // P2TR
        // Using 0x04 (type_tag) and a 32-byte hash
        // Source: transaction a7115c7267dbb4aab62b37818d431b784fe731f4d2f9fa0939a9980d581690ec
        // Corresponds to address `bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf`
        let address = "bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let desc = Descriptor::try_from(address.clone()).unwrap();
        assert_eq!(desc.type_tag(), P2tr);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn op_return_script() {
        // OP_RETURN in hex string replacing the 6a (`OP_RETURN`)
        // for a 0x00 (type_tag) byte for `OP_RETURN`.
        // Source: https://bitcoin.stackexchange.com/a/29555
        //         and transaction 8bae12b5f4c088d940733dcd1455efc6a3a69cf9340e17a981286d3778615684
        let s = "00636861726c6579206c6f766573206865696469";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_op_return());
        // Maximum size is 83 bytes.
        // See: https://github.com/bitcoin/bitcoin/blob/master/doc/release-notes/release-notes-0.12.0.md#relay-any-sequence-of-pushdatas-in-op_return-outputs-now-allowed
        assert!(script.len() < 83);
    }

    #[test]
    fn op_return_script_large() {
        // Test OP_RETURN script generation for payloads requiring OP_PUSHDATA1/2/4.
        // Bitcoin Script push data encoding boundaries:
        // - 0-75 bytes: direct push (length byte is opcode)
        // - 76-255 bytes: OP_PUSHDATA1 + 1-byte length
        // - 256-65535 bytes: OP_PUSHDATA2 + 2-byte length (LE)
        // - 65536+ bytes: OP_PUSHDATA4 + 4-byte length (LE)
        use bitcoin::{opcodes::all::OP_RETURN, script::Instruction};
        for len in [75, 76, 255, 256, 65535, 65536] {
            let data = vec![0xff; len];
            let desc = Descriptor::new_op_return(&data).unwrap();

            let script = desc.to_script();
            assert!(script.is_op_return());
            let mut iter = script.instructions();
            assert_eq!(iter.next(), Some(Ok(Instruction::Op(OP_RETURN))));
            assert!(
                matches!(iter.next(), Some(Ok(Instruction::PushBytes(x))) if x.as_bytes() == data)
            );
            assert_eq!(iter.next(), None);
        }
    }

    #[test]
    fn op_return_push_bytes_conversion() {
        // Test that PushBytes conversion works correctly at encoding boundaries.
        // This verifies the refactored to_script() implementation using ScriptBuf::new_op_return.
        use bitcoin::{opcodes::all::OP_RETURN, script::Instruction};
        for len in [0, 1, 75, 76, 255, 256, 65535, 65536] {
            let data = vec![0xab; len];

            // Verify PushBytes conversion succeeds for valid payload sizes
            let push_bytes =
                <&PushBytes>::try_from(data.as_slice()).expect("should convert to PushBytes");

            // Verify ScriptBuf::new_op_return produces valid script
            let script = ScriptBuf::new_op_return(push_bytes);
            assert!(script.is_op_return());

            // Verify payload is correctly encoded in the script
            let mut iter = script.instructions();
            assert_eq!(iter.next(), Some(Ok(Instruction::Op(OP_RETURN))));
            assert!(
                matches!(iter.next(), Some(Ok(Instruction::PushBytes(x))) if x.as_bytes() == data)
            );
            assert_eq!(iter.next(), None);
        }
    }

    #[test]
    fn p2pkh_script() {
        // P2PKH
        // Using 0x01 (type_tag) and a 20-byte hash
        // Source: transaction 8bae12b5f4c088d940733dcd1455efc6a3a69cf9340e17a981286d3778615684
        // Corresponds to address `1HnhWpkMHMjgt167kvgcPyurMmsCQ2WPgg`
        let s = "01b8268ce4d481413c4e848ff353cd16104291c45b";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_p2pkh())
    }

    #[test]
    fn p2sh_script() {
        // P2SH
        // Using 0x02 (type_tag) and a 20-byte hash
        // Source: transaction a0f1aaa2fb4582c89e0511df0374a5a2833bf95f7314f4a51b55b7b71e90ce0f
        // Corresponds to address `3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V`
        let s = "02748284390f9e263a4b766a75d0633c50426eb875";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_p2sh())
    }

    #[test]
    fn p2wpkh_script() {
        // P2WPKH
        // Using 0x03 (type_tag) and a 20-byte hash
        // Source: transaction 7c53ba0f1fc65f021749cac6a9c163e499fcb2e539b08c040802be55c33d32fe
        // Corresponds to address `bc1qvugyzunmnq5y8alrmdrxnsh4gts9p9hmvhyd40`
        let s = "03671041727b982843f7e3db4669c2f542e05096fb";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_p2wpkh())
    }

    #[test]
    fn p2wsh_script() {
        // P2WSH
        // Using 0x03 (type_tag) and a 32-byte hash
        // Source: transaction fbf3517516ebdf03358a9ef8eb3569f96ac561c162524e37e9088eb13b228849
        // Corresponds to address `bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65`
        let s = "0365f91a53cb7120057db3d378bd0f7d944167d43a7dcbff15d6afc4823f1d3ed3";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_p2wsh())
    }

    #[test]
    fn p2a_script() {
        // P2A
        // Using 0x04 (type_tag) and a 0-byte payload
        // Source: transaction c054743f0f3ecfac2cf08c40c7dd36fcb38928cf8e07d179693ca2692d041848
        // Corresponds to address `bc1pfeessrawgf`
        let s = "04";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert_eq!(script.len(), 4);
        assert_eq!(script.as_bytes(), &[0x51, 0x02, 0x4e, 0x73]);

        // Validate against rust-bitcoin's WitnessProgram::is_p2a()
        let witness_program = WitnessProgram::new(WitnessVersion::V1, &P2A_PROGRAM_BYTES).unwrap();
        assert!(witness_program.is_p2a());
        assert_eq!(witness_program.program().as_bytes(), P2A_PROGRAM_BYTES);
    }

    #[test]
    fn p2tr_script() {
        // P2TR
        // Using 0x04 (type_tag) and a 32-byte hash
        // Source: transaction a7115c7267dbb4aab62b37818d431b784fe731f4d2f9fa0939a9980d581690ec
        // Corresponds to address `bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf`
        let s = "040f0c8db753acbd17343a39c2f3f4e35e4be6da749f9e35137ab220e7b238a667";
        let desc = Descriptor::from_str(s).unwrap();

        let script = desc.to_script();
        assert!(script.is_p2tr())
    }

    #[test]
    fn from_pubkey_hash() {
        // P2PKH
        // Using 0x01 (type_tag) and a 20-byte hash
        // Source: transaction 8bae12b5f4c088d940733dcd1455efc6a3a69cf9340e17a981286d3778615684
        // Corresponds to address `1HnhWpkMHMjgt167kvgcPyurMmsCQ2WPgg`
        let hash = "b8268ce4d481413c4e848ff353cd16104291c45b";
        let hash = hash.parse::<PubkeyHash>().unwrap();
        let desc = Descriptor::from(hash);
        assert_eq!(desc.type_tag(), P2pkh);

        let address = Address::p2pkh(hash, Network::Bitcoin);
        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn from_script_hash() {
        // P2SH
        // Using 0x02 (type_tag) and a 20-byte hash
        // Source: transaction a0f1aaa2fb4582c89e0511df0374a5a2833bf95f7314f4a51b55b7b71e90ce0f
        // Corresponds to address `3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V`
        let hash = "748284390f9e263a4b766a75d0633c50426eb875";
        let hash = hash.parse::<ScriptHash>().unwrap();
        let desc = Descriptor::from(hash);
        assert_eq!(desc.type_tag(), P2sh);

        let address = Address::p2sh_from_hash(hash, Network::Bitcoin);
        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn from_witness_program() {
        // P2WPKH
        // Using 0x03 (type_tag) and a 20-byte hash
        // Source: transaction 7c53ba0f1fc65f021749cac6a9c163e499fcb2e539b08c040802be55c33d32fe
        // Corresponds to address `bc1qvugyzunmnq5y8alrmdrxnsh4gts9p9hmvhyd40`
        let address = "bc1qvugyzunmnq5y8alrmdrxnsh4gts9p9hmvhyd40";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let witness_program = address.witness_program().unwrap();
        let desc = Descriptor::try_from(witness_program).unwrap();
        assert_eq!(desc.type_tag(), P2wpkh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);

        // P2WSH
        // Using 0x03 (type_tag) and a 32-byte hash
        // Source: transaction fbf3517516ebdf03358a9ef8eb3569f96ac561c162524e37e9088eb13b228849
        // Corresponds to address `bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65`
        let address = "bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let witness_program = address.witness_program().unwrap();
        let desc = Descriptor::try_from(witness_program).unwrap();
        assert_eq!(desc.type_tag(), P2wsh);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);

        // P2A
        // Using 0x04 (type_tag) and a 0-byte payload
        // Source: transaction c054743f0f3ecfac2cf08c40c7dd36fcb38928cf8e07d179693ca2692d041848
        // Corresponds to address `bc1pfeessrawgf`
        let address = "bc1pfeessrawgf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let witness_program = address.witness_program().unwrap();
        let desc = Descriptor::try_from(witness_program).unwrap();
        assert_eq!(desc.type_tag(), P2a);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);

        // P2TR
        // Using 0x04 (type_tag) and a 32-byte hash
        // Source: transaction a7115c7267dbb4aab62b37818d431b784fe731f4d2f9fa0939a9980d581690ec
        // Corresponds to address `bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf`
        let address = "bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let witness_program = address.witness_program().unwrap();
        let desc = Descriptor::try_from(witness_program).unwrap();
        assert_eq!(desc.type_tag(), P2tr);

        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn xonly_pubkey() {
        // P2TR
        // Using 0x04 (type_tag) and a 32-byte hash
        // Source: transaction a7115c7267dbb4aab62b37818d431b784fe731f4d2f9fa0939a9980d581690ec
        // Corresponds to address `bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf`
        let xonly_pk = "0f0c8db753acbd17343a39c2f3f4e35e4be6da749f9e35137ab220e7b238a667";
        let xonly_pk = xonly_pk.parse::<XOnlyPublicKey>().unwrap();
        let desc = Descriptor::from(xonly_pk);
        assert_eq!(desc.type_tag(), P2tr);

        let address = "bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn tweaked_pubkey() {
        // P2TR
        // Using 0x04 (type_tag) and a 32-byte hash
        // Source: transaction a7115c7267dbb4aab62b37818d431b784fe731f4d2f9fa0939a9980d581690ec
        // Corresponds to address `bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf`
        let xonly_pk = "0f0c8db753acbd17343a39c2f3f4e35e4be6da749f9e35137ab220e7b238a667";
        let xonly_pk = xonly_pk.parse::<XOnlyPublicKey>().unwrap();
        let tweaked_pk = xonly_pk.dangerous_assume_tweaked();
        let desc = Descriptor::from(tweaked_pk);
        assert_eq!(desc.type_tag(), P2tr);

        let address = "bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);
    }

    #[test]
    fn p2tr_from_internal_key_bip86() {
        // BIP 86 test vector, first receiving address m/86'/0'/0'/0/0
        let internal_key = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
            .parse::<XOnlyPublicKey>()
            .unwrap();
        let output_key = "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
            .parse::<XOnlyPublicKey>()
            .unwrap();
        let desc = Descriptor::new_p2tr_from_internal_key(internal_key, None);
        assert_eq!(desc.type_tag(), P2tr);
        assert_eq!(desc.payload(), output_key.serialize());

        let address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .assume_checked();
        let address_translated = desc.to_address(Network::Bitcoin).unwrap();
        assert_eq!(address, address_translated);

        // `From<XOnlyPublicKey>` takes the key as the output key, so it gives another address
        assert_ne!(Descriptor::from(internal_key), desc);
    }

    #[test]
    fn p2tr_from_internal_key_matches_address_p2tr() {
        let internal_key = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
            .parse::<XOnlyPublicKey>()
            .unwrap();
        let merkle_root = TapNodeHash::from_byte_array([1u8; 32]);
        for merkle_root in [None, Some(merkle_root)] {
            let desc = Descriptor::new_p2tr_from_internal_key(internal_key, merkle_root);
            let address = Address::p2tr(SECP256K1, internal_key, merkle_root, Network::Bitcoin);
            assert_eq!(desc.to_address(Network::Bitcoin).unwrap(), address);
            assert_eq!(Descriptor::try_from(address).unwrap(), desc);
        }
    }
}
