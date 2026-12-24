// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilMilestoneEscrowV1.abi.json (sigil-spec 0.4.0-rc.1).
pragma solidity ^0.8.24;

interface ISigilMilestoneEscrowV1 {
    function createMilestoneEscrow(bytes32 escrowId, bytes32 supplierFacilityKeyHash, uint8 requiredArchetype, bytes32 blindedPartSpecCommitment, uint256 principalMinorUnits, uint64 deadlineTimestamp) external returns (bool created);
    function submitCreExternalOracleAttestation(bytes32 attestationId, uint8 oracleSourceKind, bytes32 externalRecordCommitment, uint8 quorumSignersM, uint8 totalOracleNodesN, bytes calldata donAggregateProof) external returns (bool recorded);
    function releaseMilestoneWithZkPomw(bytes32 escrowId, uint8 processArchetype, bytes32 epochCommitmentId, bytes32 pomwNullifierHash, bytes32 creAttestationId) external returns (uint256 releasedMinorUnits);
    function triggerProofOfReserveCircuitBreaker(bytes32 creReserveAttestationId, uint32 observedReserveDriftPpm) external returns (bool vaultPaused);
    event MilestoneSettledFastPay(bytes32 indexed escrowId, bytes32 indexed pomwNullifierHash, bytes32 indexed creAttestationId, uint256 releasedMinorUnits);
    event ProofOfReserveCircuitBreakerTripped(bytes32 indexed creReserveAttestationId, uint32 observedReserveDriftPpm);
    error OracleQuorumInsufficient(uint8 quorumSignersM, uint8 totalOracleNodesN);
    error ProofOfReserveDriftExceeded(uint32 observedDriftPpm);
    error RevokedHardwareTpmKey(bytes32 deviceKeyHash);
    error UnverifiedZkPomwNullifier(bytes32 pomwNullifierHash);
}
