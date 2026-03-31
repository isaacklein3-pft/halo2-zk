"""
Pytest unit tests for the Halo2 ZK Privacy Spec for Verified Inference Envelopes.

All envelope fixtures produced by the real ambient_inference.py module using
the real UNLSelectionEngine and FleetReadinessAuditor.

Covers all 10 required scenarios:
  1.  Valid envelope produces verifiable proof
  2.  Tampered output_digest fails verification
  3.  Tampered input_digest fails verification
  4.  Public inputs extraction excludes private fields
  5.  integrity_floor constraint rejects non-zero score on integrity failure
  6.  Quorum constraint rejects below-minimum validator count
  7.  Empty UNL recommendation envelope handled
  8.  model_version mismatch between envelope and circuit fails
  9.  Timestamp bounds check enforced
  10. Proof artifact schema validation
"""

import copy
import sys
import time

import pytest

sys.path.insert(0, "/mnt/user-data/uploads")
sys.path.insert(0, "/home/claude/pft_unl")
sys.path.insert(0, "/home/claude/pft_inference")

from fleet_readiness_audit import (
    FleetReadinessAuditor,
    TelemetrySnapshot,
    SIGNAL_HEARTBEAT, SIGNAL_LATENCY_P95, SIGNAL_CEREMONY_SUCCESS,
    SIGNAL_SLOT_PARTICIPATION, SIGNAL_RESOURCE, SIGNAL_INTEGRITY, SIGNAL_FRESHNESS,
)
from unl_engine import UNLSelectionEngine
from ambient_inference import envelope_wrap, _sha256_hex
from zk_envelope_circuit import (
    CIRCUIT_MODEL_VERSION,
    CIRCUIT_MODEL_VERSION_HASH,
    ZKEnvelopeCircuit,
    PrivateWitness,
    ProofArtifact,
    PublicInputVector,
    ValidatorWitness,
    mock_prove,
    mock_verify,
    public_inputs_extract,
)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

CHANNELS = [
    SIGNAL_HEARTBEAT, SIGNAL_LATENCY_P95, SIGNAL_CEREMONY_SUCCESS,
    SIGNAL_SLOT_PARTICIPATION, SIGNAL_RESOURCE, SIGNAL_INTEGRITY, SIGNAL_FRESHNESS,
]

FIXED_NOW = 1774580100.0  # within 24h of FIXED_SELECTION_TS
FIXED_SELECTION_TS = 1774580000.0


def _entry(wallet: str, op: str) -> dict:
    return {
        "wallet_address": wallet,
        "software_version": "2.1.0",
        "operator_id": op,
        "expected_telemetry_channels": CHANNELS,
        "deployment_metadata": {
            "environment": "mainnet",
            "region": "us-east-1",
            "deploy_timestamp": "2026-03-25T00:00:00Z",
        },
    }


def _healthy(wallet: str) -> TelemetrySnapshot:
    return TelemetrySnapshot(
        wallet_address=wallet,
        heartbeat_age_seconds=30.0,
        latency_p95_ms=180.0,
        ceremony_success_rate=0.98,
        slot_participation_rate=0.97,
        resource_utilization_pct=62.0,
        integrity_pass=True,
        freshness_age_seconds=45.0,
    )


def _integrity_failed(wallet: str) -> TelemetrySnapshot:
    return TelemetrySnapshot(
        wallet_address=wallet,
        heartbeat_age_seconds=30.0,
        latency_p95_ms=180.0,
        ceremony_success_rate=0.98,
        slot_participation_rate=0.97,
        resource_utilization_pct=62.0,
        integrity_pass=False,
        freshness_age_seconds=45.0,
    )


def _make_envelope_and_witness(
    wallets=("rAlpha1", "rBeta2"),
    ops=("op-A", "op-B"),
    integrity_fails=(),
    min_trust_threshold=0.60,
):
    """Build a real envelope and a matching private witness."""
    manifest = [_entry(w, o) for w, o in zip(wallets, ops)]
    telemetry = {
        w: _integrity_failed(w) if w in integrity_fails else _healthy(w)
        for w in wallets
    }
    report = FleetReadinessAuditor().audit(manifest, telemetry).to_dict()
    engine = UNLSelectionEngine(min_trust_threshold=min_trust_threshold)
    rec = engine.select(report, now=FIXED_SELECTION_TS)
    envelope = envelope_wrap(report, None, rec)

    # Build witness from rec candidates
    validator_witnesses = []
    for c in rec.candidates:
        validator_witnesses.append(ValidatorWitness(
            wallet_address=c.wallet_address,
            composite_score=c.composite_score,
            integrity_pass=(c.exclusion_reason != "INTEGRITY_FAILURE"),
        ))

    qualifying = sum(1 for c in rec.candidates if c.included)
    witness = PrivateWitness(
        validators=validator_witnesses,
        fleet_size=len(wallets),
        qualifying_count=qualifying,
        min_trust_threshold=min_trust_threshold,
    )
    return envelope, witness, rec


# ---------------------------------------------------------------------------
# TEST 1: Valid envelope produces verifiable proof
# ---------------------------------------------------------------------------

class TestValidProof:
    def test_valid_envelope_proves_and_verifies(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        public_inputs = public_inputs_extract(envelope, witness)
        assert mock_verify(proof, public_inputs) is True

    def test_proof_artifact_has_all_fields(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        assert proof.public_inputs is not None
        assert proof.proof_bytes is not None
        assert proof.circuit_version == CIRCUIT_MODEL_VERSION
        assert proof.proved_at > 0

    def test_all_8_constraints_evaluated(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        log = proof.proof_bytes["constraint_log"]
        assert len(log) == 8
        expected = {
            "C1_request_hash_integrity", "C2_input_digest_format",
            "C3_output_digest_format", "C4_model_version_match",
            "C5_timestamp_bounds", "C6_composite_score_range",
            "C7_integrity_floor_applied", "C8_quorum_threshold_met",
        }
        assert set(log.keys()) == expected


# ---------------------------------------------------------------------------
# TEST 2: Tampered output_digest fails verification
# ---------------------------------------------------------------------------

class TestTamperedOutputDigest:
    def test_tampered_output_digest_fails_verify(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)

        # Tamper: create public inputs with wrong output_digest
        pi = public_inputs_extract(envelope, witness)
        tampered_pi = PublicInputVector(
            request_hash=pi.request_hash,
            input_digest=pi.input_digest,
            output_digest="a" * 64,
            model_version_hash=pi.model_version_hash,
            timestamp_unix=pi.timestamp_unix,
            quorum_threshold_met=pi.quorum_threshold_met,
            integrity_floor_applied=pi.integrity_floor_applied,
        )
        assert mock_verify(proof, tampered_pi) is False

    def test_proof_output_digest_committed(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        assert proof.proof_bytes["output_digest_committed"] == envelope.output_digest


# ---------------------------------------------------------------------------
# TEST 3: Tampered input_digest fails verification
# ---------------------------------------------------------------------------

class TestTamperedInputDigest:
    def test_tampered_input_digest_fails_verify(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)

        pi = public_inputs_extract(envelope, witness)
        tampered_pi = PublicInputVector(
            request_hash=pi.request_hash,
            input_digest="b" * 64,
            output_digest=pi.output_digest,
            model_version_hash=pi.model_version_hash,
            timestamp_unix=pi.timestamp_unix,
            quorum_threshold_met=pi.quorum_threshold_met,
            integrity_floor_applied=pi.integrity_floor_applied,
        )
        assert mock_verify(proof, tampered_pi) is False

    def test_tampered_request_hash_fails_prove(self):
        envelope, witness, _ = _make_envelope_and_witness()
        # Manually corrupt the request_hash in the envelope
        from ambient_inference import AmbientInferenceEnvelope
        corrupted = AmbientInferenceEnvelope(
            request_hash="c" * 64,
            model_version=envelope.model_version,
            input_digest=envelope.input_digest,
            output_digest=envelope.output_digest,
            timestamp=envelope.timestamp,
            attestation_stub=envelope.attestation_stub,
            selection_timestamp=envelope.selection_timestamp,
        )
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(corrupted, witness, now=FIXED_NOW)


# ---------------------------------------------------------------------------
# TEST 4: Public inputs extraction excludes private fields
# ---------------------------------------------------------------------------

class TestPublicInputsExtraction:
    def test_public_inputs_has_no_individual_scores(self):
        envelope, witness, _ = _make_envelope_and_witness()
        pi = public_inputs_extract(envelope, witness)
        pi_dict = pi.__dict__
        # No per-validator scores or wallet addresses in public inputs
        assert "composite_score" not in pi_dict
        assert "validators" not in pi_dict
        assert "wallet_address" not in pi_dict

    def test_public_inputs_has_correct_fields(self):
        envelope, witness, _ = _make_envelope_and_witness()
        pi = public_inputs_extract(envelope, witness)
        assert pi.request_hash == envelope.request_hash
        assert pi.input_digest == envelope.input_digest
        assert pi.output_digest == envelope.output_digest
        assert len(pi.model_version_hash) == 64
        assert isinstance(pi.quorum_threshold_met, bool)
        assert isinstance(pi.integrity_floor_applied, bool)

    def test_public_inputs_excludes_attestation_stub(self):
        envelope, witness, _ = _make_envelope_and_witness()
        pi = public_inputs_extract(envelope, witness)
        pi_dict = pi.__dict__
        assert "attestation_stub" not in pi_dict


# ---------------------------------------------------------------------------
# TEST 5: integrity_floor constraint rejects non-zero score on integrity failure
# ---------------------------------------------------------------------------

class TestIntegrityFloorConstraint:
    def test_integrity_floor_violated_raises(self):
        envelope, witness, _ = _make_envelope_and_witness(
            integrity_fails=("rAlpha1",)
        )
        # Manually construct a bad witness where integrity-failed validator
        # has a nonzero composite score
        bad_validators = [
            ValidatorWitness(
                wallet_address="rAlpha1",
                composite_score=0.75,  # should be 0.0 due to integrity failure
                integrity_pass=False,
            ),
            ValidatorWitness(
                wallet_address="rBeta2",
                composite_score=0.85,
                integrity_pass=True,
            ),
        ]
        bad_witness = PrivateWitness(
            validators=bad_validators,
            fleet_size=2,
            qualifying_count=1,
            min_trust_threshold=0.60,
        )
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(envelope, bad_witness, now=FIXED_NOW)

    def test_integrity_floor_correctly_applied_passes(self):
        # Use 5 validators with 1 integrity failure so quorum (4/5=80%) is still met
        wallets = ("rAlpha1", "rBeta2", "rGamma3", "rDelta4", "rEpsilon5")
        ops     = ("op-A",   "op-B",   "op-A",    "op-B",    "op-A")
        envelope, witness, _ = _make_envelope_and_witness(
            wallets=wallets,
            ops=ops,
            integrity_fails=("rAlpha1",),
            min_trust_threshold=0.0,
        )
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        pi = public_inputs_extract(envelope, witness)
        assert mock_verify(proof, pi) is True
        assert pi.integrity_floor_applied is True


# ---------------------------------------------------------------------------
# TEST 6: Quorum constraint rejects below-minimum validator count
# ---------------------------------------------------------------------------

class TestQuorumConstraint:
    def test_below_quorum_raises(self):
        envelope, witness, _ = _make_envelope_and_witness()
        # Manually construct witness with qualifying_count below quorum
        bad_witness = PrivateWitness(
            validators=witness.validators,
            fleet_size=10,
            qualifying_count=1,  # 1/10 = 10% < 80% minimum
            min_trust_threshold=0.60,
        )
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(envelope, bad_witness, now=FIXED_NOW)

    def test_exactly_at_quorum_passes(self):
        # 2 of 2 validators qualify = 100% >= 80%
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        pi = public_inputs_extract(envelope, witness)
        assert mock_verify(proof, pi) is True
        assert pi.quorum_threshold_met is True


# ---------------------------------------------------------------------------
# TEST 7: Empty UNL recommendation envelope handled
# ---------------------------------------------------------------------------

class TestEmptyUNLEnvelope:
    def test_empty_fleet_envelope_fails_prove(self):
        report = FleetReadinessAuditor().audit([], {}).to_dict()
        engine = UNLSelectionEngine()
        rec = engine.select(report, now=FIXED_SELECTION_TS)
        envelope = envelope_wrap(report, None, rec)

        empty_witness = PrivateWitness(
            validators=[],
            fleet_size=0,
            qualifying_count=0,
            min_trust_threshold=0.60,
        )
        # Empty fleet fails C8 (quorum) -- no validators
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(envelope, empty_witness, now=FIXED_NOW)

    def test_empty_fleet_public_inputs_extract_works(self):
        report = FleetReadinessAuditor().audit([], {}).to_dict()
        engine = UNLSelectionEngine()
        rec = engine.select(report, now=FIXED_SELECTION_TS)
        envelope = envelope_wrap(report, None, rec)

        empty_witness = PrivateWitness(
            validators=[],
            fleet_size=0,
            qualifying_count=0,
            min_trust_threshold=0.60,
        )
        pi = public_inputs_extract(envelope, empty_witness)
        assert pi.quorum_threshold_met is False
        assert pi.integrity_floor_applied is False


# ---------------------------------------------------------------------------
# TEST 8: model_version mismatch between envelope and circuit fails
# ---------------------------------------------------------------------------

class TestModelVersionMismatch:
    def test_wrong_model_version_fails_prove(self):
        envelope, witness, _ = _make_envelope_and_witness()
        # Circuit configured to expect a different model version
        wrong_circuit = ZKEnvelopeCircuit(
            expected_model_version_hash=_sha256_hex(
                b"unl-selection-engine-v2.0.0"
            )
        )
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(envelope, witness, circuit=wrong_circuit, now=FIXED_NOW)

    def test_correct_model_version_passes(self):
        envelope, witness, _ = _make_envelope_and_witness()
        circuit = ZKEnvelopeCircuit(
            expected_model_version_hash=CIRCUIT_MODEL_VERSION_HASH
        )
        proof = mock_prove(envelope, witness, circuit=circuit, now=FIXED_NOW)
        pi = public_inputs_extract(envelope, witness)
        assert mock_verify(proof, pi) is True


# ---------------------------------------------------------------------------
# TEST 9: Timestamp bounds check enforced
# ---------------------------------------------------------------------------

class TestTimestampBounds:
    def test_stale_envelope_fails_prove(self):
        envelope, witness, _ = _make_envelope_and_witness()
        # Use a now that is 48 hours after selection_timestamp
        stale_now = envelope.selection_timestamp + 48 * 3600
        with pytest.raises(ValueError, match="Circuit unsatisfiable"):
            mock_prove(envelope, witness, now=stale_now)

    def test_fresh_envelope_passes_timestamp_check(self):
        envelope, witness, _ = _make_envelope_and_witness()
        fresh_now = envelope.selection_timestamp + 60  # 60 seconds later
        proof = mock_prove(envelope, witness, now=fresh_now)
        pi = public_inputs_extract(envelope, witness)
        assert mock_verify(proof, pi) is True

    def test_c5_constraint_directly(self):
        envelope, witness, _ = _make_envelope_and_witness()
        circuit = ZKEnvelopeCircuit(timestamp_freshness_window=3600)
        # 30 minutes after = within 1h window
        ok, msg = circuit.c5_timestamp_bounds(envelope, now=envelope.selection_timestamp + 1800)
        assert ok is True
        # 2 hours after = outside 1h window
        ok, msg = circuit.c5_timestamp_bounds(envelope, now=envelope.selection_timestamp + 7200)
        assert ok is False


# ---------------------------------------------------------------------------
# TEST 10: Proof artifact schema validation
# ---------------------------------------------------------------------------

class TestProofArtifactSchema:
    def test_proof_artifact_to_dict_has_required_keys(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        d = proof.to_dict()
        assert "public_inputs" in d
        assert "proof_bytes" in d
        assert "circuit_version" in d
        assert "proved_at" in d

    def test_proof_bytes_has_constraint_log(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        assert "constraint_log" in proof.proof_bytes
        assert proof.proof_bytes["constraint_count"] == 8
        assert proof.proof_bytes["all_constraints_satisfied"] is True

    def test_public_inputs_in_artifact_are_correct_types(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        d = proof.to_dict()
        pi = d["public_inputs"]
        assert isinstance(pi["request_hash"], str)
        assert len(pi["request_hash"]) == 64
        assert isinstance(pi["quorum_threshold_met"], bool)
        assert isinstance(pi["integrity_floor_applied"], bool)
        assert isinstance(pi["timestamp_unix"], float)

    def test_mock_verify_rejects_corrupted_proof_bytes(self):
        envelope, witness, _ = _make_envelope_and_witness()
        proof = mock_prove(envelope, witness, now=FIXED_NOW)
        pi = public_inputs_extract(envelope, witness)

        # Corrupt the proof
        bad_proof = ProofArtifact(
            public_inputs=proof.public_inputs,
            proof_bytes={"all_constraints_satisfied": False},
            circuit_version=proof.circuit_version,
            proved_at=proof.proved_at,
        )
        assert mock_verify(bad_proof, pi) is False
