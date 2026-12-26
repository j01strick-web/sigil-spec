// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilDeviceKeyRegistryV1.abi.json (sigil-spec 0.6.10).
pragma solidity ^0.8.24;

/// @title ISigilDeviceKeyRegistryV1
/// @custom:security-contact security@sigilprotocol.org
interface ISigilDeviceKeyRegistryV1 {
    function registerOwnerMasterKey(bytes32 facilityKeyHash, uint8 custodyModel, uint8 thresholdM, uint8 totalGuardiansN, bytes32 ownerPubKeyX, bytes32 ownerPubKeyY, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (bool registered);
    function grantDelegatedDeviceKey(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint8 deploymentMode, uint8 processArchetype, bytes32 devicePubKeyX, bytes32 devicePubKeyY, uint64 validFromUnixMs, uint64 validUntilUnixMs, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (bool granted);
    function revokeDelegatedDeviceKey(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint8 revocationReason, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (uint64 revokedAtTimestamp);
    function isDeviceKeyActive(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint64 atUnixMs) external view returns (bool active, bytes32 devicePubKeyX, bytes32 devicePubKeyY, uint8 deploymentMode, uint8 processArchetype);
    event DelegatedDeviceKeyGranted(bytes32 indexed facilityKeyHash, bytes32 indexed deviceKeyHash, uint64 validUntilUnixMs, uint64 policySequence);
    event DelegatedDeviceKeyRevoked(bytes32 indexed facilityKeyHash, bytes32 indexed deviceKeyHash, uint8 indexed revocationReason, uint64 policySequence);
    error InvalidSecp256r1PublicKeyPoint(bytes32 pubKeyX, bytes32 pubKeyY);
    error StalePolicySequence(uint64 providedSequence, uint64 currentSequence);
    function getOwnerMasterKey(bytes32 facilityKeyHash) external view returns (bool registered, uint8 custodyModel, uint8 thresholdM, uint8 totalGuardiansN, uint64 policySequence, bytes32 ownerPubKeyX, bytes32 ownerPubKeyY);
    function registerRecoveryGuardians(bytes32 facilityKeyHash, bytes32[] calldata guardianKeyHashes, bytes32[] calldata guardianPubKeyXs, bytes32[] calldata guardianPubKeyYs, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (uint8 guardianCount);
    function getGuardianPublicKey(bytes32 facilityKeyHash, bytes32 guardianKeyHash) external view returns (bool active, bytes32 guardianPubKeyX, bytes32 guardianPubKeyY);
    event RecoveryGuardiansRegistered(bytes32 indexed facilityKeyHash, uint8 guardianCount, uint64 policySequence);
    error OwnerMasterKeyAlreadyRegistered(bytes32 facilityKeyHash);
    error OwnerKeyFingerprintMismatch(bytes32 expectedKeyHash, bytes32 derivedKeyHash);
    function domainChainId() external view returns (uint64 chainId);
    function domainSeparator() external view returns (bytes32 separator);
    function eip712Domain() external view returns (bytes1 fields, string memory name, string memory version, uint256 chainId, address verifyingContract, bytes32 salt, uint256[] memory extensions);
    event EIP712DomainChanged();
    function supportsInterface(bytes4 interfaceId) external view returns (bool supported);
    function registerSmartAccountOwner(bytes32 facilityKeyHash, address smartAccountOrVerifier, bytes calldata verifierKey, uint64 policySequence, bytes calldata signature) external returns (bool registered);
    event SmartAccountOwnerRegistered(bytes32 indexed facilityKeyHash, address indexed smartAccountOrVerifier, uint64 policySequence);
    error InvalidSmartAccountSignature(bytes32 facilityKeyHash, address smartAccountOrVerifier);
}
