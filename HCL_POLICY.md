<!-- SPDX-License-Identifier: Apache-2.0 -->

# Global Hardware Compatibility List (`sigil-hcl`) Qualification Policy

`sigil-hcl` provides objective, vendor-neutral hardware profiles allowing factories worldwide to purchase locally certified industrial power meters, vibration/tamper sensors, cellular gateways, and Industrial PCs from regional electrical distributors. Listing is strictly merit-based with zero listing fees.

## Qualification Modes

### Mode A — Cellular Sidecar (Default Wedge)
* **Topology:** External supply-side 3-phase power metering and magnetic vibration/tamper sensors covering up to 8 machines per bay with zero plant LAN or PLC wiring.
* **Metering:** 50/60 Hz 3-phase support (including 600 V Canadian industrial supply), active/reactive power, power factor, and harmonic telemetry; operational accuracy Class <= 1.0% (IEC 62053-21 / ANSI).
* **Connectivity:** Multi-band LTE-M / NB-IoT cellular gateway supporting GSMA SGP.32 remote eSIM provisioning with outbound-only encrypted uplink.
* **Root of Trust:** Hardware secure element or TPM 2.0 supporting P-256 signing with customer key custody.
* **Evidence:** Valid regional electrical/EMC/RF certs (e.g., UL/CSA, CE, RCM, FCC/ISED/TELEC), pinned SKU/firmware revision, and 72-hour offline replay conformance pass.

### Mode B — Inline Vault & Hardware Airlock
* **Topology:** Fanless dual-homed Industrial PC (isolated OT machine NIC + separate uplink NIC) supporting MTConnect / OPC UA / ROS 2, controller Golden Image backup, and `< 5 ms` equipment-protection holds.
* **Root of Trust:** Mandatory discrete ISO/IEC 11889 TPM 2.0 chip supporting measured boot and P-256 hardware attestation.
* **Evidence:** All Mode A certifications plus deterministic real-time jitter benchmark (`< 5 ms` loop budget) and Hardware-in-the-Loop (HIL) fault-injection logs.

## SKU Pinning & Lifecycle States

Every `sigil-hcl` entry is pinned to `(Manufacturer, Exact SKU / Hardware Rev, Verified Firmware Version / Digest, Regional Cert IDs, Conformance Suite Tag)`:

* **`PROVISIONAL`:** Submitted with valid certificates and vendor/community test logs; awaiting independent bench reproduction.
* **`ACTIVE`:** Independently reproduced against the current conformance suite; eligible for Tier 3 `"Listed on sigil-hcl"` reference for the exact pinned SKU and firmware.
* **`DEPRECATED`:** Manufacturer EOL or superseded; retains existing LTS schema compatibility.
* **`SUSPENDED` / `DELISTED`:** Immediate suspension upon unpatched critical CVE, revoked certification, confirmed spoofing flaw, or breaking firmware drift.

## Mandatory Legal-Metrology & Functional-Safety Disclaimers

1. **Legal Metrology Non-Substitution:** Operational sub-meters listed on `sigil-hcl` reconcile against—and **NEVER substitute for**—utility-approved revenue billing meters certified under Measurement Canada, Australia NMI M 6, EU MID (2014/32/EU), or ANSI C12.1.
2. **Functional Human-Safety Non-Substitution:** Mode B equipment-protection triggers operate strictly **behind** certified physical E-stop circuits and human-safety relays engineered to ISO 13849-1, IEC 62061, and ISO 10218:2025. Listing on `sigil-hcl` does not confer a PL/SIL safety rating.
