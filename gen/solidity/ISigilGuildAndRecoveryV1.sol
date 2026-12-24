// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilGuildAndRecoveryV1.abi.json (sigil-spec 0.4.0-rc.1).
pragma solidity ^0.8.24;

interface ISigilGuildAndRecoveryV1 {
    function submitKAnonymousGuildBid(bytes32 bidIdHash, uint8 trustTier, uint32 anonymitySetSizeK, bytes32 cohortMembersMerkleRoot, bytes32 sealedPriceCommitment, bytes32 capacityNullifierHash, bytes32 as9102DualQualDigest, bytes32 bidderSigR, bytes32 bidderSigS) external returns (bool accepted);
    function initiateOwnerKeyRecovery(bytes32 oldOwnerKeyHash, bytes32 newOwnerKeyHash, bytes32 newOwnerPubKeyX, bytes32 newOwnerPubKeyY, uint64 newPolicySequence, uint32 contestationTimelockS, bytes32[] calldata guardianSignerHashes, bytes32[] calldata guardianSigRs, bytes32[] calldata guardianSigSs) external returns (uint64 effectiveAfterTimestamp);
    function recordDeadTpmRotation(bytes32 facilityOwnerKeyHash, bytes32 failedDeviceKeyHash, bytes32 replacementDeviceKeyHash, bytes32 replacementPubKeyX, bytes32 replacementPubKeyY, bytes32 lastValidPreFaultEpochRoot, bytes32 replacementTpmSigR, bytes32 replacementTpmSigS, bytes32 p256OwnerSigR, bytes32 p256OwnerSigS) external returns (bytes32 rotationId);
    function transferAssetCarfaxProvenance(bytes32 equipmentChassisCommitment, bytes32 sellerOwnerKeyHash, bytes32 buyerOwnerKeyHash, bytes32 sellerClosingEpochRoot, bytes32 buyerOpeningGenesisRoot, bytes32 zkLifetimePedigreeDigest, bytes32 sellerSigR, bytes32 sellerSigS, bytes32 buyerSigR, bytes32 buyerSigS) external returns (bytes32 transferReceiptId);
    event GuildClearingBidSubmitted(bytes32 indexed bidIdHash, bytes32 indexed cohortMembersMerkleRoot, uint8 indexed trustTier, uint32 anonymitySetSizeK);
    event AssetCarfaxOwnershipTransferred(bytes32 indexed equipmentChassisCommitment, bytes32 indexed sellerOwnerKeyHash, bytes32 indexed buyerOwnerKeyHash, bytes32 zkLifetimePedigreeDigest);
    error KAnonymityFloorViolated(uint32 providedK);
    error MissingTierAAs9102DualQualification(bytes32 bidIdHash);
    error RecoveryTimelockBelow24Hours(uint32 providedTimelockS);
    error InvalidGuardianQuorumSignature(bytes32 guardianKeyHash);
    error InvalidBilateralTransferSignature(bytes32 signerKeyHash);
    error SelfTransferProhibited(bytes32 ownerKeyHash);
}
