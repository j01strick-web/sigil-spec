// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilZkPomwVerifierV1.abi.json (sigil-spec 0.5.5).
pragma solidity ^0.8.24;

interface ISigilZkPomwVerifierV1 {
    function verifyPomwProof(uint8 processArchetype, bytes32 epochCommitmentId, bytes32 nullifierHash, bytes32[] calldata publicInputs, bytes calldata proofBytes) external returns (bool verified);
    function verifyPomwProofView(uint8 processArchetype, bytes32 epochCommitmentId, bytes32 nullifierHash, bytes32[] calldata publicInputs, bytes calldata proofBytes) external view returns (bool valid);
    function isNullifierConsumed(bytes32 nullifierHash) external view returns (bool consumed);
    function getVerifiedNullifierRecord(bytes32 nullifierHash) external view returns (bool consumed, uint8 processArchetype, uint8 workMagnitudeTier, bytes32 epochCommitmentId, bytes32 circuitVkHash, bytes32 policyOrAlloyCommitment);
    event PomwProofVerified(bytes32 indexed epochCommitmentId, bytes32 indexed nullifierHash, uint8 indexed processArchetype);
    error NullifierAlreadyConsumed(bytes32 nullifierHash);
    error InvalidZkPomwProof(uint8 processArchetype);
    error UnsupportedProcessArchetype(uint8 processArchetype);
    error EmptyPublicInputs();
    function domainChainId() external view returns (uint64 chainId);
}
