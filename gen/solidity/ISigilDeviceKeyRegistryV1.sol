// SPDX-License-Identifier: Apache-2.0
// DO NOT EDIT — Deterministically generated from abi/ISigilDeviceKeyRegistryV1.abi.json (sigil-spec 0.4.0-rc.1).
pragma solidity ^0.8.24;

interface ISigilDeviceKeyRegistryV1 {
    function registerOwnerMasterKey(bytes32 facilityKeyHash, uint8 custodyModel, uint8 thresholdM, uint8 totalGuardiansN, bytes32 ownerPubKeyX, bytes32 ownerPubKeyY, bytes32 ownerSigR, bytes32 ownerSigS) external returns (bool registered);
    function grantDelegatedDeviceKey(bytes32 facilityKeyHash, bytes32 deviceKeyHash, bytes32 devicePubKeyX, bytes32 devicePubKeyY, uint64 validUntilUnixMs, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (bool granted);
    function revokeDelegatedDeviceKey(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint8 revocationReason, uint64 policySequence, bytes32 ownerSigR, bytes32 ownerSigS) external returns (uint64 revokedAtTimestamp);
    function isDeviceKeyActive(bytes32 facilityKeyHash, bytes32 deviceKeyHash, uint64 atUnixMs) external view returns (bool active, bytes32 devicePubKeyX, bytes32 devicePubKeyY);
    event DelegatedDeviceKeyGranted(bytes32 indexed facilityKeyHash, bytes32 indexed deviceKeyHash, uint64 validUntilUnixMs, uint64 policySequence);
    event DelegatedDeviceKeyRevoked(bytes32 indexed facilityKeyHash, bytes32 indexed deviceKeyHash, uint8 indexed revocationReason, uint64 policySequence);
    error InvalidSecp256r1PublicKeyPoint(bytes32 pubKeyX, bytes32 pubKeyY);
    error StalePolicySequence(uint64 providedSequence, uint64 currentSequence);
}
