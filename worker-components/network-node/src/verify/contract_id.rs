// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// The app contract a request names (BCS variant 0 = Aptos, 1 = Solana). Only Aptos contracts
/// are served; a Solana contract still decodes, so the node can reject it with a clear error.
#[derive(Serialize, Deserialize)]
pub enum ContractId {
    Aptos(AptosContractId),
    Solana(SolanaContractId),
}

/// An Aptos module: the node calls its `on_ace_prf_request` view on the chain `chain_id`.
#[derive(Serialize, Deserialize)]
pub struct AptosContractId {
    pub chain_id: u8,
    pub module_addr: [u8; 32],
    pub module_name: String,
}

/// A Solana program, as the TS SDK encodes it.
#[derive(Serialize, Deserialize)]
pub struct SolanaContractId {
    pub known_chain_name: String,
    /// 32 bytes.
    pub program_id: Vec<u8>,
}
