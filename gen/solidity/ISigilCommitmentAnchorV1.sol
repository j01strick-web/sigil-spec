// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilCommitmentAnchorV1.abi.json (sigil-spec 0.5.5).
pragma solidity ^0.8.24;

interface ISigilCommitmentAnchorV1 {
    function anchorEpochCommitment(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint64 epochIndex, uint64 epochWindowStartUnixMs, uint32 epochCadenceS, uint32 fixedTreeDepth, bytes32 blindedMerkleRoot, bytes32 blindedLeafCountCommitment, bytes32 prevEpochMerkleRoot, bytes32 p256SignatureR, bytes32 p256SignatureS) external returns (bytes32 commitmentId);
    function getEpochCommitment(bytes32 facilityKeyHash, uint64 epochIndex) external view returns (bytes32 blindedMerkleRoot, bytes32 blindedLeafCountCommitment, bytes32 prevEpochMerkleRoot, uint64 anchoredAtTimestamp, bool verifiedHardwareKey);
    function getCommitmentById(bytes32 commitmentId) external view returns (bool exists, bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint64 epochIndex, bytes32 blindedMerkleRoot, uint64 anchoredAtTimestamp, bool verifiedHardwareKey);
    function verifyP256HardwareAttestation(bytes32 digest, bytes32 r, bytes32 s, bytes32 pubKeyX, bytes32 pubKeyY) external view returns (bool valid);
    event EpochCommitmentAnchored(bytes32 indexed facilityKeyHash, bytes32 deviceKeyHash, uint64 indexed epochIndex, bytes32 blindedMerkleRoot, bytes32 blindedLeafCountCommitment, bytes32 indexed commitmentId);
    error InvalidHardwareP256Signature(bytes32 facilityKeyHash);
    error SignatureMalleabilityHighS(bytes32 s);
    error InvalidEpochCadenceOrDepth(uint32 epochCadenceS, uint32 fixedTreeDepth);
    error BrokenPreviousEpochChain(bytes32 expectedPrevRoot, bytes32 providedPrevRoot);
    error EpochAlreadyAnchored(bytes32 facilityKeyHash, uint64 epochIndex);
    error RevokedOrUnauthorizedDeviceKey(bytes32 facilityKeyHash, bytes32 deviceKeyHash);
    function domainChainId() external view returns (uint64 chainId);
}
