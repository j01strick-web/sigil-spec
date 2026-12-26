// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilMilestoneEscrowV1.abi.json (sigil-spec 0.6.10).
pragma solidity ^0.8.24;

/// @title ISigilMilestoneEscrowV1
/// @custom:security-contact security@sigilprotocol.org
interface ISigilMilestoneEscrowV1 {
    function createMilestoneEscrow(bytes32 escrowId, bytes32 buyerFacilityKeyHash, bytes32 supplierFacilityKeyHash, uint8 requiredArchetype, uint8 requiredWorkMagnitudeTier, bytes32 blindedPartSpecCommitment, address settlementToken, uint256 principalMinorUnits, uint64 deadlineTimestamp) external returns (bool created);
    function submitCreExternalOracleAttestation(bytes32 attestationId, uint8 oracleSourceKind, bytes32 externalRecordCommitment, uint32 observedMetricOrDriftPpm, uint64 attestedAtUnixMs, uint8 quorumSignersM, uint8 totalOracleNodesN, bytes calldata donAggregateProof) external returns (bool recorded);
    function releaseMilestoneWithZkPomw(bytes32 escrowId, uint8 processArchetype, uint8 provenWorkMagnitudeTier, bytes32 epochCommitmentId, bytes32 pomwNullifierHash, bytes32 provenPartSpecCommitment, bytes32 creAttestationId) external returns (uint256 releasedMinorUnits);
    function triggerProofOfReserveCircuitBreaker(bytes32 creReserveAttestationId) external returns (bool vaultPaused);
    event MilestoneSettledFastPay(bytes32 indexed escrowId, bytes32 indexed pomwNullifierHash, bytes32 indexed creAttestationId, uint256 releasedMinorUnits);
    event ProofOfReserveCircuitBreakerTripped(bytes32 indexed creReserveAttestationId, uint32 observedReserveDriftPpm);
    error OracleQuorumInsufficient(uint8 quorumSignersM, uint8 totalOracleNodesN);
    error ProofOfReserveDriftExceeded(uint32 observedDriftPpm);
    error RevokedHardwareTpmKey(bytes32 deviceKeyHash);
    error UnverifiedZkPomwNullifier(bytes32 pomwNullifierHash);
    function refundExpiredEscrow(bytes32 escrowId) external returns (uint256 refundedMinorUnits);
    function disputeMilestoneEscrow(bytes32 escrowId, bytes32 disputeEvidenceDigest, bytes32 disputerKeyHash, bytes32 disputerSigR, bytes32 disputerSigS) external returns (bool disputed);
    function resumeAfterReserveRestored(bytes32 creReserveAttestationId) external returns (bool resumed);
    event MilestoneEscrowRefunded(bytes32 indexed escrowId, uint256 refundedMinorUnits);
    event MilestoneEscrowDisputed(bytes32 indexed escrowId, bytes32 disputeEvidenceDigest);
    event ProofOfReserveCircuitBreakerResumed(bytes32 indexed creReserveAttestationId);
    error EscrowDeadlineNotReached(uint64 deadlineTimestamp);
    error NullifierClaimMismatch(bytes32 nullifierHash, bytes32 expectedPartSpecCommitment, uint8 requiredWorkMagnitudeTier);
    error ReserveDriftWithinHealthyBounds(uint32 attestedDriftPpm);
    function domainChainId() external view returns (uint64 chainId);
    function getMilestoneEscrow(bytes32 escrowId) external view returns (bool exists, bool settled, bool disputed, bytes32 buyerFacilityKeyHash, bytes32 supplierFacilityKeyHash, uint8 requiredArchetype, uint8 requiredWorkMagnitudeTier, bytes32 blindedPartSpecCommitment, address settlementToken, uint256 principalMinorUnits, uint64 deadlineTimestamp);
    function getCreOracleAttestation(bytes32 attestationId) external view returns (bool recorded, uint8 oracleSourceKind, bytes32 externalRecordCommitment, uint32 observedMetricOrDriftPpm, uint64 attestedAtUnixMs, uint8 quorumSignersM, uint8 totalOracleNodesN);
    function domainSeparator() external view returns (bytes32 separator);
    function eip712Domain() external view returns (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions);
    event EIP712DomainChanged();
    function supportsInterface(bytes4 interfaceId) external view returns (bool supported);
    function claimableProceeds(bytes32 facilityKeyHash, address settlementToken) external view returns (uint256 amountMinorUnits);
    function withdrawClaimableProceeds(bytes32 facilityKeyHash, address settlementToken, address recipient, uint64 withdrawalNonce, bytes32 ownerSigR, bytes32 ownerSigS) external returns (uint256 withdrawnMinorUnits);
    event ProceedsWithdrawn(bytes32 indexed facilityKeyHash, address indexed settlementToken, address indexed recipient, uint256 amountMinorUnits);
    error UnsupportedFeeOnTransferOrRebasingToken(address token);
    error InvalidWithdrawalAuthorization(bytes32 facilityKeyHash);
    error ZeroClaimableProceeds(bytes32 facilityKeyHash, address settlementToken);
}
