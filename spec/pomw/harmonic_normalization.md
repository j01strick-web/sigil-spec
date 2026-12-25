<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dimensionless `f/f0` Harmonic Normalization Specification (`SPEC-02.2`)

* **Specification Status:** Normative (`v0.3.1` — IEC 61000-4-7 & IEEE 519-2022 Dual-Mode Verified)
* **Wire Bindings:** `sigil.v1.NormalizedHarmonicBin`, `sigil.v1.ThreePhaseElectricalFrame` (`proto/sigil/v1/pomw_archetypes.proto`)
* **Conformance Vectors:** `tests/conformance/pomw_fft_50hz_60hz_vectors.json`

## 1. Scope & Industrial Motivation (Informative)

Independent manufacturing plants operate across two primary utility mains frequencies worldwide: **60 Hz** (e.g., 600 V 3-phase in Canada, 480 V in the United States, 220/380 V in parts of Brazil and eastern Japan) and **50 Hz** (e.g., 400/415 V in Australia, the European Union, the United Kingdom, India, and western Japan).

If Proof of Mechanical Work (PoMW) classifiers or Zero-Knowledge witness circuits indexed spectral signatures in raw hertz (`Hz`), an identical 6-pulse VFD CNC spindle drive or thyristor heat-treat furnace would emit its 5th and 7th line-current harmonics at `300 Hz / 420 Hz` in Calgary or Houston, versus `250 Hz / 350 Hz` in Sydney or Stuttgart. That raw-frequency split would force duplicate calibration models and break cross-border federated guild verification.

This specification defines the normative transformation mapping 3-phase electrical waveforms onto a **dimensionless harmonic order axis** (`r = f / f0`) so identical mechanical loads yield bit-compatible normalized PoMW spectral bins across 50 Hz and 60 Hz power grids.

## 2. Normative Requirements (RFC 2119 / ISO 80000)

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, and `MAY` in this section are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174).

### 2.1 Fundamental Grid Frequency Tracking (`f0`)

1. Edge metering runtimes `MUST` measure the instantaneous fundamental mains frequency `fundamental_grid_freq_hz` (`f0`, in coherent SI `Hz` per ISO 80000-3) over each analysis window rather than assuming static nominal constants of `50.0 Hz` or `60.0 Hz`.
2. Validated industrial grid operation `MUST` lie within the tracking band `47.0 Hz <= f0 <= 63.0 Hz`. Frames outside this band `MUST` flag an off-grid / inverter-fault condition rather than emitting normalized grid harmonics.

### 2.2 Coherent 10-Cycle Observation Window (IEC 61000-4-7 Alignment)

1. `ThreePhaseElectricalFrame.harmonic_window_standard` supports two grid-invariant rectangular (unweighted — NO Hann/Hamming amplitude windowing per IEC 61000-4-7 Clause 4.4.1) measurement modes:
   * **`HARMONIC_WINDOW_STANDARD_IEC_61000_4_7_200MS_10_12_CYCLE` (IEC 61000-4-7 / IEEE 519-2022 Standard Power Analyzer Mode):** Fixed nominal `200.0 ms` observation window (`Delta_f = 5.0 Hz`) spanning **`N_cycles = 10` fundamental periods on 50 Hz systems** (`47.5 Hz <= f0 <= 52.5 Hz`, `Delta_r = 0.10`) and **`N_cycles = 12` fundamental periods on 60 Hz systems** (`57.0 Hz <= f0 <= 63.0 Hz`, `Delta_r = 1/12 = 0.0833`). Integer harmonic orders (`r = 1.0, 2.0, 3.0, 5.0, 7.0, ..., 50.0`) map identically under both 10-cycle 50 Hz and 12-cycle 60 Hz windows.
   * **`HARMONIC_WINDOW_STANDARD_PLL_10_CYCLE_SYNCHRONOUS` (10-Cycle PLL Sideband Mode):** Spans **`N_cycles = 10` fundamental mains cycles** on both grids for uniform sub-harmonic sideband bin spacing:
   * At nominal `f0 = 50.0 Hz`: `T_window = 10 / 50.0 = 0.200 s` (`200.0 ms`), giving frequency bin spacing `Delta_f = 5.0 Hz` and dimensionless order spacing **`Delta_r = 0.10`**.
   * At nominal `f0 = 60.0 Hz`: `T_window = 10 / 60.0 = 0.16666667 s` (`166.67 ms`), giving frequency bin spacing `Delta_f = 6.0 Hz` and identical dimensionless order spacing **`Delta_r = 0.10`**.
2. **Mode 1 — PLL Cycle-Synchronous Sampling (Recommended):** When the ADC or sub-meter DSP locks its sample rate `f_s = M * f0` with `M >= 128` samples per fundamental cycle (`N = 10 * M >= 1280` samples; Nyquist limit `r_max = M / 2 >= 64.0`), discrete Fourier transform (DFT) bin `m` (`1 <= m <= 250`) maps directly to dimensionless harmonic order:
   `r_m = m / 10.0` (`0.1 <= r_m <= 25.0`).
3. **Mode 2 — Fixed-Rate Asynchronous ADC Resampling:** When hardware samples at a fixed crystal clock `f_s` (requiring `f_s >= 4000.0 Hz` so `r = 25.0` at `63.0 Hz` satisfies Nyquist `2 * 1575 Hz = 3150 Hz < f_s`), the runtime `MUST` resample or apply periodic Hann-windowed sinc interpolation onto the canonical 10-cycle phase grid `theta_n = 2 * pi * (10 * n / N)` (`N = 1280`) prior to DFT evaluation so output `order_ratio_f_over_f0` values align onto exact `Delta_r = 0.10` multiples.

### 2.3 Dimensionless Amplitude & Relative Phase Normalization

Let `X[m]` denote the single-sided complex DFT coefficient at bin `m` (`r_m = m / 10.0`), and let `X[10]` denote the fundamental mains frequency component (`r = 1.0`, `|X[10]| > 0`):

1. **Dimensionless Order (`order_ratio_f_over_f0`):** `r_m = f_m / f0 = m / 10.0`, quantized to 4 decimal places.
2. **Dimensionless Magnitude (`magnitude_ratio`):**
   `A_hat(r_m) = |X[m]| / |X[10]|`
   Note that `A_hat(1.0) == 1.0` regardless of whether a 20 kW machine draws `21.6 A` on a `600 V / 60 Hz` Canadian feeder or `32.4 A` on a `400 V / 50 Hz` Australian/European feeder.
3. **Fundamental-Referenced Phase (`phase_rad`):** To remain invariant to arbitrary window trigger start times `t_0`, the phase angle `phi_hat(r_m)` in radians (`rad`) `MUST` be referenced to the fundamental phase `phi(1.0) = arg(X[10])` and wrapped into `[-pi, pi]`:
   `phi_hat(r_m) = wrap_pi( arg(X[m]) - r_m * arg(X[10]) )`
4. **Sparsity Threshold & Total Harmonic Distortion (`total_harmonic_distortion_ratio`):**
   * Bins with `A_hat(r_m) < 1.0e-4` (`-80 dBc`) `SHOULD` be omitted from `normalized_harmonic_bins` to keep wire payloads compact over Mode A LTE-M uplinks.
   * `total_harmonic_distortion_ratio` (`THD_I`) `MUST` equal `sqrt( sum_{r_m != 1.0} A_hat(r_m)^2 )` over `0.1 <= r_m <= 25.0`.

### 2.4 Conformance Equivalence Gate

Across the published synthetic 50 Hz and 60 Hz reference waveforms for all four PoMW archetypes (`Rotary/Subtractive`, `Thermal/Batch`, `Arc/Deposition`, and `Cyclic/Mechanical`), any conforming implementation `MUST` produce identical `order_ratio_f_over_f0` bin sequences and agree within:

* `max |A_hat_60Hz(r) - A_hat_50Hz(r)| <= 1.0e-6` (cycle-synchronous Mode 1) or `<= 5.0e-4` (fixed-rate resampled Mode 2)
* `|THD_60Hz - THD_50Hz| <= 1.0e-6`

## 6. Monotonic SI-Second & Anti-Leap-Smear Time Discipline (`BP-17`)

1. Edge metering runtimes `MUST NOT` enable NTP leap-second smearing on timebases driving `200 ms` IEC 61000-4-7 harmonic windows or `< 5 ms` `EdgeReflexInterrupt` loops (smearing stretches the SI second by `11–46 ppm` and corrupts interharmonic bin alignment).
2. `CRITICAL_SETTLEMENT` frames `SHOULD` assert `EpochTimeEnvelope.leap_second_smearing_disabled = true` and `cryptographic_sync_authenticated = true` (verifying `IEEE 1588-2019` §16.14 `AUTHENTICATION TLV` or `IETF RFC 8915` NTS-KE).
