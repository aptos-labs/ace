// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use super::shared::aptos::AptosContractId;

/// The app contract a request names (BCS variant 0 = Aptos, 1 = Solana). Only Aptos contracts
/// are served; a Solana contract still decodes, so the node can reject it with a clear error.
#[derive(Serialize, Deserialize)]
pub enum ContractId {
    Aptos(AptosContractId),
    Solana(SolanaContractId),
}

/// A Solana program, as the TS SDK encodes it.
#[derive(Serialize, Deserialize)]
pub struct SolanaContractId {
    pub known_chain_name: String,
    /// 32 bytes.
    pub program_id: Vec<u8>,
}
