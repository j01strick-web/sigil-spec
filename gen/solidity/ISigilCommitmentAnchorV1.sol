// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilCommitmentAnchorV1.abi.json (sigil-spec 0.1.0-alpha.2).
pragma solidity ^0.8.24;

interface ISigilCommitmentAnchorV1 {
    function anchorEpochCommitment(bytes32 facilityKeyHash, uint64 epochIndex, bytes32 blindedMerkleRoot, uint32 chaffLeafCount, bytes32 p256SignatureR, bytes32 p256SignatureS) external returns (bytes32 commitmentId);
    function getEpochCommitment(bytes32 facilityKeyHash, uint64 epochIndex) external view returns (bytes32 blindedMerkleRoot, uint64 anchoredAtTimestamp, bool verifiedHardwareKey);
    function verifyP256HardwareAttestation(bytes32 digest, bytes32 r, bytes32 s, bytes32 pubKeyX, bytes32 pubKeyY) external view returns (bool valid);
    event EpochCommitmentAnchored(bytes32 indexed facilityKeyHash, uint64 indexed epochIndex, bytes32 blindedMerkleRoot, bytes32 indexed commitmentId);
    error InvalidHardwareP256Signature(bytes32 facilityKeyHash);
    error EpochAlreadyAnchored(bytes32 facilityKeyHash, uint64 epochIndex);
}
