// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilZkPomwVerifierV1.abi.json (sigil-spec 0.6.10).
pragma solidity ^0.8.24;

/// @title ISigilZkPomwVerifierV1
/// @custom:security-contact security@sigilprotocol.org
interface ISigilZkPomwVerifierV1 {
    function verifyPomwProof(uint8 processArchetype, bytes32 epochCommitmentId, bytes32 nullifierHash, bytes32[] calldata publicInputs, bytes calldata proofBytes) external returns (bool verified);
    function verifyPomwProofView(uint8 processArchetype, bytes32 epochCommitmentId, bytes32 nullifierHash, bytes32[] calldata publicInputs, bytes calldata proofBytes) external view returns (bool valid);
    function isNullifierConsumed(bytes32 nullifierHash) external view returns (bool consumed);
    function getVerifiedNullifierRecord(bytes32 nullifierHash) external view returns (bool consumed, uint8 processArchetype, uint8 workMagnitudeTier, bytes32 epochCommitmentId, bytes32 circuitVkHash, bytes32 policyOrAlloyCommitment, uint8 proofSystem);
    event PomwProofVerified(bytes32 indexed epochCommitmentId, bytes32 indexed nullifierHash, uint8 indexed processArchetype);
    error NullifierAlreadyConsumed(bytes32 nullifierHash);
    error InvalidZkPomwProof(uint8 processArchetype);
    error UnsupportedProcessArchetype(uint8 processArchetype);
    error EmptyPublicInputs();
    function domainChainId() external view returns (uint64 chainId);
    function domainSeparator() external view returns (bytes32 separator);
    function eip712Domain() external view returns (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions);
    event EIP712DomainChanged();
    function supportsInterface(bytes4 interfaceId) external view returns (bool supported);
}
