"""
Halo2 ZK Privacy Specification for Verified Inference Envelopes
Post Fiat Network -- Superstructure L1 Mainnet Transition

Mock Halo2 prover/verifier for AmbientInferenceEnvelope proofs.
See SPEC_MD constant below for the full technical specification.
"""

from __future__ import annotations

SPEC_MD = (
    "# Halo2 ZK Privacy Specification for Verified Inference Envelopes\n\n"

    "## Overview\n\n"
    "This specification defines a zero-knowledge proof system over the "
    "AmbientInferenceEnvelope produced by the UNL Selection Engine. The goal is "
    "to allow any network participant to verify that a valid UNL scoring decision "
    "was executed correctly without accessing the raw fleet audit data or individual "
    "validator trust scores. This is the critical missing layer between the verified "
    "inference module (ambient_inference.py) and on-chain auditability on the Post "
    "Fiat L1.\n\n"
    "The proof system follows the Halo2 PLONKish arithmetic circuit model. This "
    "module implements a mock prover/verifier that faithfully simulates the "
    "constraint system. The mock prover is a direct translation aid: every "
    "constraint defined here maps one-to-one to an actual Halo2 circuit gate that "
    "a Rust implementation would use. The mock prover runs the same constraint "
    "checks in Python so the spec can be validated before the Rust circuit is built.\n\n"

    "---\n\n"

    "## Threat Model\n\n"
    "The threat being addressed is selective disclosure fraud. Without ZK proofs, "
    "a network participant publishing a UNL recommendation can claim it was produced "
    "by the AI scoring engine while actually substituting manually constructed "
    "output. The AmbientInferenceEnvelope (SHA-256 digests of inputs and outputs) "
    "establishes that something was hashed, but does not prove the scoring "
    "computation was executed correctly. An adversary could:\n\n"
    "1. Construct a fake audit report that favors specific validators.\n"
    "2. Run the scoring engine on that fake report.\n"
    "3. Publish the resulting envelope with the real input_digest swapped out.\n"
    "4. Claim the UNL is AI-generated when it was manipulated.\n\n"
    "The ZK circuit prevents this by proving, in zero knowledge, that:\n"
    "- The composite scores used to rank validators are within valid range [0, 1].\n"
    "- Any validator with an integrity failure has a composite score of exactly 0.\n"
    "- The quorum threshold was met before the UNL was finalized.\n"
    "- The output_digest commits to a recommendation satisfying all constraints.\n"
    "- The model_version matches the expected circuit version.\n"
    "- The envelope timestamp falls within an acceptable freshness window.\n\n"
    "The prover knows the private witness data (individual validator scores, raw "
    "telemetry). The verifier sees only the public inputs (hashes and aggregate "
    "flags) and the proof. The verifier learns nothing about which specific "
    "validators failed or what their scores were.\n\n"

    "---\n\n"

    "## Public Inputs vs Private Witnesses\n\n"
    "### Public Inputs (revealed to the verifier)\n\n"
    "These fields are safe to publish because they reveal no private data about "
    "individual validators. They are the minimum information needed to anchor the "
    "proof to a specific inference event.\n\n"
    "| Field | Source | Rationale |\n"
    "|---|---|---|\n"
    "| request_hash | envelope.request_hash | Unique identifier for this inference event. Binding all other fields prevents proof reuse. |\n"
    "| input_digest | envelope.input_digest | Commits to the fleet audit report without revealing its contents. |\n"
    "| output_digest | envelope.output_digest | Commits to the UNL recommendation without revealing per-validator scores. |\n"
    "| model_version_hash | SHA-256 of envelope.model_version | Proves the correct model was used without embedding the version string in the proof. |\n"
    "| timestamp_unix | Parsed from envelope.selection_timestamp | Allows freshness checks without revealing exact creation metadata. |\n"
    "| quorum_threshold_met | Derived: quorum_report.quorum_passed | Boolean flag. Verifier checks quorum was satisfied without seeing validator counts. |\n"
    "| integrity_floor_applied | Derived: any candidate has integrity failure | Boolean flag. Verifier learns whether at least one validator was floored, not which ones. |\n\n"

    "### Private Witnesses (known only to the prover)\n\n"
    "These fields contain sensitive validator-level data. Revealing them would "
    "expose which specific validators were scored low, which operators had "
    "integrity failures, and what the raw fleet health state was.\n\n"
    "| Field | Sensitivity |\n"
    "|---|---|\n"
    "| Per-validator composite_score values | Reveals relative trust ranking of operators |\n"
    "| Per-validator integrity_pass booleans | Reveals which specific validators had failures |\n"
    "| Fleet audit report contents | Reveals raw telemetry: latency, resource, heartbeat gaps |\n"
    "| history_map records | Reveals historical integrity violations per operator |\n"
    "| Individual dimension scores | Reveals per-dimension trust breakdown per validator |\n"
    "| attestation_stub | Contains signing key material references |\n\n"

    "---\n\n"

    "## Circuit Constraint Descriptions\n\n"
    "The ZKEnvelopeCircuit enforces 8 named constraints. In a Halo2 PLONKish "
    "circuit each constraint corresponds to a custom gate or lookup argument.\n\n"

    "### C1: request_hash_integrity\n"
    "The request_hash must equal SHA-256 of the canonical JSON of the five binding "
    "fields: input_digest, model_version, output_digest, selection_timestamp, "
    "timestamp. This prevents substituting a valid proof from one inference event "
    "into a different event's context.\n\n"

    "### C2: input_digest_format\n"
    "The input_digest must be a 64-character lowercase hex string. In the arithmetic "
    "circuit this is enforced as a range check over the 256-bit field element "
    "representing the digest.\n\n"

    "### C3: output_digest_format\n"
    "Same format constraint as C2, applied to output_digest. Both checks share "
    "the same gate template in the actual Halo2 implementation.\n\n"

    "### C4: model_version_match\n"
    "The SHA-256 of the model_version string must match the circuit's hardcoded "
    "expected version hash. A proof generated by a different model version is "
    "invalid even if all other constraints pass.\n\n"

    "### C5: timestamp_bounds\n"
    "The envelope's selection_timestamp must fall within a configurable freshness "
    "window relative to the current verification time. Default window is 86400 "
    "seconds (24 hours). Envelopes older than the window are rejected to prevent "
    "replay of stale UNL decisions.\n\n"

    "### C6: composite_score_range\n"
    "For every validator in the private witness set, the composite trust score "
    "must satisfy 0.0 <= score <= 1.0. In the arithmetic circuit this is a "
    "range check decomposing the score into bits.\n\n"

    "### C7: integrity_floor_applied\n"
    "For every validator whose private witness includes integrity_pass = False, "
    "the composite_score must equal exactly 0.0. This is the binary integrity floor "
    "from the UNL engine (M5 2.1). The public output integrity_floor_applied flag "
    "is set to True if any such validator exists in the witness.\n\n"

    "### C8: quorum_threshold_met\n"
    "The count of validators with composite_score >= min_trust_threshold must be "
    ">= round(fleet_size * min_quorum_fraction). The min_quorum_fraction is a "
    "circuit parameter (default 0.80 per M5 Val Ops). The verifier checks the "
    "public quorum_threshold_met flag rather than the raw counts.\n\n"

    "---\n\n"

    "## Proof Size and Verification Cost Estimates\n\n"
    "These estimates are for a production Halo2 implementation using the KZG "
    "polynomial commitment scheme over the BN254 curve.\n\n"
    "Proof size: approximately 1.2-2.0 KB for a circuit of this depth. The 8 "
    "constraints translate to a circuit with depth roughly 50-100 rows at the "
    "PLONKish level.\n\n"
    "Proving time: 2-10 seconds on commodity hardware for a fleet of up to 100 "
    "validators. The dominant cost is multi-scalar multiplication over BN254 for "
    "the KZG commitments. A fleet of 20 validators (the founding cohort size) takes "
    "under 2 seconds.\n\n"
    "Verification time: under 10 milliseconds. Halo2 verification is constant "
    "time with respect to witness size.\n\n"
    "On-chain verification: a Solidity verifier contract for a Halo2/KZG proof "
    "of this size costs approximately 250,000-350,000 gas. This is within range "
    "for L1 transaction inclusion but expensive enough to warrant batching multiple "
    "envelope proofs via proof aggregation in a later milestone.\n\n"

    "---\n\n"

    "## Integration Pathway\n\n"
    "The ZK circuit integrates with the existing Ambient Verified Inference module "
    "at the point where envelope_wrap returns an AmbientInferenceEnvelope.\n\n"
    "Current flow (without ZK):\n"
    "UNLSelectionEngine.select() -> envelope_wrap() -> AmbientInferenceEnvelope\n\n"
    "Target flow (with ZK):\n"
    "UNLSelectionEngine.select() -> envelope_wrap() -> AmbientInferenceEnvelope\n"
    "  -> mock_prove(envelope, witness) -> ProofArtifact\n"
    "  -> publish(envelope, proof) to L1\n\n"
    "Any participant can then run:\n"
    "  public_inputs = public_inputs_extract(envelope, witness)\n"
    "  valid = mock_verify(proof, public_inputs)\n\n"
    "The ProofArtifact carries the envelope's public inputs plus the proof bytes. "
    "The witness (private validator scores and audit data) never leaves the prover "
    "node. The L1 contract calls the Solidity verifier with the proof and public "
    "inputs. If mock_verify passes, the UNL decision is considered provably correct "
    "by consensus rules.\n\n"
    "The attestation_stub field in AmbientInferenceEnvelope is designed to "
    "eventually carry the proof bytes or a commitment to the proof, making the "
    "envelope self-contained for on-chain submission.\n"
)

import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

sys.path.insert(0, "/home/claude/pft_inference")

from ambient_inference import (
    AmbientInferenceEnvelope,
    MODEL_VERSION,
    _canonical_json,
    _sha256_hex,
)

# ---------------------------------------------------------------------------
# Circuit constants
# ---------------------------------------------------------------------------

CIRCUIT_MODEL_VERSION        = MODEL_VERSION
CIRCUIT_MODEL_VERSION_HASH   = _sha256_hex(CIRCUIT_MODEL_VERSION.encode("utf-8"))
CIRCUIT_MIN_QUORUM_FRACTION  = 0.80   # M5 Val Ops minimum
CIRCUIT_MIN_TRUST_THRESHOLD  = 0.60   # Default UNL engine threshold
TIMESTAMP_FRESHNESS_WINDOW_S = 86400  # 24 hours


# ---------------------------------------------------------------------------
# Public input vector
# ---------------------------------------------------------------------------

@dataclass
class PublicInputVector:
    """
    The public inputs derived from an AmbientInferenceEnvelope.
    These are revealed to the verifier. No private witness data is included.
    """
    request_hash:           str    # envelope.request_hash (64-char hex)
    input_digest:           str    # envelope.input_digest (64-char hex)
    output_digest:          str    # envelope.output_digest (64-char hex)
    model_version_hash:     str    # SHA-256 of envelope.model_version
    timestamp_unix:         float  # envelope.selection_timestamp
    quorum_threshold_met:   bool   # whether quorum was satisfied
    integrity_floor_applied: bool  # whether any validator was integrity-floored

    def to_list(self) -> list:
        """Ordered list for circuit verification."""
        return [
            self.request_hash,
            self.input_digest,
            self.output_digest,
            self.model_version_hash,
            self.timestamp_unix,
            self.quorum_threshold_met,
            self.integrity_floor_applied,
        ]


# ---------------------------------------------------------------------------
# Private witness
# ---------------------------------------------------------------------------

@dataclass
class ValidatorWitness:
    """Private witness data for a single validator."""
    wallet_address:  str
    composite_score: float   # 0.0-1.0 weighted trust score
    integrity_pass:  bool    # NODE_INTEGRITY result


@dataclass
class PrivateWitness:
    """
    Private witness supplied to the prover alongside the envelope.
    Never revealed to the verifier.
    """
    validators:          list[ValidatorWitness]
    fleet_size:          int
    qualifying_count:    int
    min_trust_threshold: float
    min_quorum_fraction: float = CIRCUIT_MIN_QUORUM_FRACTION


# ---------------------------------------------------------------------------
# Proof artifact
# ---------------------------------------------------------------------------

@dataclass
class ProofArtifact:
    """
    Simulated proof output from the mock prover.

    In a production Halo2 implementation, proof_bytes would be the
    serialized Halo2 proof. Here it is a structured dict capturing
    which constraints were evaluated and their results.
    """
    public_inputs:   PublicInputVector
    proof_bytes:     dict[str, Any]
    circuit_version: str
    proved_at:       float

    def to_dict(self) -> dict:
        return {
            "public_inputs": {
                "request_hash":            self.public_inputs.request_hash,
                "input_digest":            self.public_inputs.input_digest,
                "output_digest":           self.public_inputs.output_digest,
                "model_version_hash":      self.public_inputs.model_version_hash,
                "timestamp_unix":          self.public_inputs.timestamp_unix,
                "quorum_threshold_met":    self.public_inputs.quorum_threshold_met,
                "integrity_floor_applied": self.public_inputs.integrity_floor_applied,
            },
            "proof_bytes":    self.proof_bytes,
            "circuit_version": self.circuit_version,
            "proved_at":      self.proved_at,
        }


# ---------------------------------------------------------------------------
# ZKEnvelopeCircuit -- 8 named constraints
# ---------------------------------------------------------------------------

class ZKEnvelopeCircuit:
    """
    Mock Halo2 arithmetic circuit for AmbientInferenceEnvelope proofs.

    Defines 8 named constraints that map directly to gates a production
    Halo2 circuit would implement. The mock_prove function runs these
    constraints against real inputs. mock_verify re-checks the constraint
    log in the proof artifact against the public inputs.

    Constraint index:
        C1  request_hash_integrity
        C2  input_digest_format
        C3  output_digest_format
        C4  model_version_match
        C5  timestamp_bounds
        C6  composite_score_range
        C7  integrity_floor_applied
        C8  quorum_threshold_met
    """

    def __init__(
        self,
        expected_model_version_hash: str   = CIRCUIT_MODEL_VERSION_HASH,
        min_quorum_fraction:         float = CIRCUIT_MIN_QUORUM_FRACTION,
        min_trust_threshold:         float = CIRCUIT_MIN_TRUST_THRESHOLD,
        timestamp_freshness_window:  float = TIMESTAMP_FRESHNESS_WINDOW_S,
    ) -> None:
        self.expected_model_version_hash = expected_model_version_hash
        self.min_quorum_fraction         = min_quorum_fraction
        self.min_trust_threshold         = min_trust_threshold
        self.timestamp_freshness_window  = timestamp_freshness_window

    def _check_sha256_hex(self, value: str) -> bool:
        return len(value) == 64 and all(c in "0123456789abcdef" for c in value)

    def c1_request_hash_integrity(
        self, envelope: AmbientInferenceEnvelope
    ) -> tuple[bool, str]:
        """C1: request_hash must equal SHA-256 of the five binding fields."""
        expected = _sha256_hex(_canonical_json({
            "input_digest":        envelope.input_digest,
            "model_version":       envelope.model_version,
            "output_digest":       envelope.output_digest,
            "selection_timestamp": envelope.selection_timestamp,
            "timestamp":           envelope.timestamp,
        }))
        ok = envelope.request_hash == expected
        return ok, f"C1: request_hash {'valid' if ok else 'INVALID'}"

    def c2_input_digest_format(
        self, envelope: AmbientInferenceEnvelope
    ) -> tuple[bool, str]:
        """C2: input_digest must be a valid 64-char lowercase hex SHA-256."""
        ok = self._check_sha256_hex(envelope.input_digest)
        return ok, f"C2: input_digest format {'valid' if ok else 'INVALID'}"

    def c3_output_digest_format(
        self, envelope: AmbientInferenceEnvelope
    ) -> tuple[bool, str]:
        """C3: output_digest must be a valid 64-char lowercase hex SHA-256."""
        ok = self._check_sha256_hex(envelope.output_digest)
        return ok, f"C3: output_digest format {'valid' if ok else 'INVALID'}"

    def c4_model_version_match(
        self, envelope: AmbientInferenceEnvelope
    ) -> tuple[bool, str]:
        """C4: SHA-256 of model_version must match the circuit's expected hash."""
        actual = _sha256_hex(envelope.model_version.encode("utf-8"))
        ok = actual == self.expected_model_version_hash
        return ok, f"C4: model_version_hash {'matches' if ok else 'MISMATCH'}"

    def c5_timestamp_bounds(
        self,
        envelope: AmbientInferenceEnvelope,
        now: Optional[float] = None,
    ) -> tuple[bool, str]:
        """C5: selection_timestamp must be within the freshness window."""
        if now is None:
            now = time.time()
        age = now - envelope.selection_timestamp
        ok = 0 <= age <= self.timestamp_freshness_window
        return ok, (
            f"C5: timestamp age {age:.0f}s "
            f"({'within' if ok else 'OUTSIDE'} {self.timestamp_freshness_window}s window)"
        )

    def c6_composite_score_range(
        self, witness: PrivateWitness
    ) -> tuple[bool, str]:
        """C6: every composite_score must be in [0.0, 1.0]."""
        violations = [
            v.wallet_address for v in witness.validators
            if not (0.0 <= v.composite_score <= 1.0)
        ]
        ok = len(violations) == 0
        return ok, f"C6: score_range {'all valid' if ok else f'VIOLATIONS: {violations}'}"

    def c7_integrity_floor_applied(
        self, witness: PrivateWitness
    ) -> tuple[bool, str]:
        """C7: integrity_pass=False must imply composite_score=0.0 (M5 2.1)."""
        violations = [
            v.wallet_address for v in witness.validators
            if not v.integrity_pass and v.composite_score != 0.0
        ]
        ok = len(violations) == 0
        return ok, (
            f"C7: integrity_floor {'applied correctly' if ok else f'VIOLATED: {violations}'}"
        )

    def c8_quorum_threshold_met(
        self, witness: PrivateWitness
    ) -> tuple[bool, str]:
        """C8: qualifying_count >= round(fleet_size * min_quorum_fraction)."""
        if witness.fleet_size == 0:
            return False, "C8: quorum FAIL -- empty fleet"
        required = max(1, round(witness.fleet_size * witness.min_quorum_fraction))
        ok = witness.qualifying_count >= required
        return ok, (
            f"C8: quorum {witness.qualifying_count}/{witness.fleet_size} "
            f"required {required} ({'MET' if ok else 'NOT MET'})"
        )

    def evaluate_all(
        self,
        envelope: AmbientInferenceEnvelope,
        witness:  PrivateWitness,
        now:      Optional[float] = None,
    ) -> dict[str, tuple[bool, str]]:
        """Run all 8 constraints and return results keyed by constraint name."""
        return {
            "C1_request_hash_integrity":  self.c1_request_hash_integrity(envelope),
            "C2_input_digest_format":     self.c2_input_digest_format(envelope),
            "C3_output_digest_format":    self.c3_output_digest_format(envelope),
            "C4_model_version_match":     self.c4_model_version_match(envelope),
            "C5_timestamp_bounds":        self.c5_timestamp_bounds(envelope, now),
            "C6_composite_score_range":   self.c6_composite_score_range(witness),
            "C7_integrity_floor_applied": self.c7_integrity_floor_applied(witness),
            "C8_quorum_threshold_met":    self.c8_quorum_threshold_met(witness),
        }


# ---------------------------------------------------------------------------
# public_inputs_extract
# ---------------------------------------------------------------------------

def public_inputs_extract(
    envelope: AmbientInferenceEnvelope,
    witness:  PrivateWitness,
) -> PublicInputVector:
    """
    Derive the public input vector from an envelope and witness.

    Only fields safe for public disclosure are included. Individual
    validator scores, integrity results, and raw telemetry are not exposed.
    """
    model_version_hash = _sha256_hex(envelope.model_version.encode("utf-8"))

    quorum_threshold_met = (
        witness.fleet_size > 0
        and witness.qualifying_count >= max(
            1, round(witness.fleet_size * witness.min_quorum_fraction)
        )
    )
    integrity_floor_applied = any(
        not v.integrity_pass for v in witness.validators
    )

    return PublicInputVector(
        request_hash=envelope.request_hash,
        input_digest=envelope.input_digest,
        output_digest=envelope.output_digest,
        model_version_hash=model_version_hash,
        timestamp_unix=envelope.selection_timestamp,
        quorum_threshold_met=quorum_threshold_met,
        integrity_floor_applied=integrity_floor_applied,
    )


# ---------------------------------------------------------------------------
# mock_prove
# ---------------------------------------------------------------------------

def mock_prove(
    envelope: AmbientInferenceEnvelope,
    witness:  PrivateWitness,
    circuit:  Optional[ZKEnvelopeCircuit] = None,
    now:      Optional[float] = None,
) -> ProofArtifact:
    """
    Simulate the Halo2 prove workflow over an AmbientInferenceEnvelope.

    Runs all 8 circuit constraints. Raises ValueError if any constraint
    fails -- a real prover would return an unsatisfiable circuit error.
    """
    if circuit is None:
        circuit = ZKEnvelopeCircuit()
    if now is None:
        now = time.time()

    results = circuit.evaluate_all(envelope, witness, now=now)

    failures = {name: msg for name, (ok, msg) in results.items() if not ok}
    if failures:
        raise ValueError(f"Circuit unsatisfiable: {'; '.join(failures.values())}")

    public_inputs = public_inputs_extract(envelope, witness)

    proof_bytes = {
        "constraint_log":              {name: msg for name, (_, msg) in results.items()},
        "all_constraints_satisfied":   True,
        "constraint_count":            len(results),
        "input_digest_committed":      envelope.input_digest,
        "output_digest_committed":     envelope.output_digest,
    }

    return ProofArtifact(
        public_inputs=public_inputs,
        proof_bytes=proof_bytes,
        circuit_version=CIRCUIT_MODEL_VERSION,
        proved_at=now,
    )


# ---------------------------------------------------------------------------
# mock_verify
# ---------------------------------------------------------------------------

def mock_verify(
    proof:         ProofArtifact,
    public_inputs: PublicInputVector,
) -> bool:
    """
    Simulate the Halo2 verify workflow.

    Checks that the proof artifact's public inputs match the supplied
    public inputs and that all constraints were satisfied during proving.
    """
    if not proof.proof_bytes.get("all_constraints_satisfied", False):
        return False

    pi = proof.public_inputs
    if pi.request_hash            != public_inputs.request_hash:
        return False
    if pi.input_digest             != public_inputs.input_digest:
        return False
    if pi.output_digest            != public_inputs.output_digest:
        return False
    if pi.model_version_hash       != public_inputs.model_version_hash:
        return False
    if pi.quorum_threshold_met     != public_inputs.quorum_threshold_met:
        return False
    if pi.integrity_floor_applied  != public_inputs.integrity_floor_applied:
        return False
    if proof.proof_bytes.get("input_digest_committed") != public_inputs.input_digest:
        return False
    if proof.proof_bytes.get("output_digest_committed") != public_inputs.output_digest:
        return False
    if proof.circuit_version != CIRCUIT_MODEL_VERSION:
        return False

    return True
