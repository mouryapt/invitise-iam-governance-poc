"""Tests for access_governance.py — RBAC policy enforcement and access certification."""

import pytest
from datetime import datetime, timedelta
from access_governance import (
    AccessGovernanceEngine, CertificationDecision,
    PolicyViolationSeverity, SeparationOfDutiesPolicy, PrivilegedAccessPolicy
)
from iam_lifecycle_engine import IAMLifecycleEngine


@pytest.fixture
def engine():
    return IAMLifecycleEngine()


@pytest.fixture
def governance():
    return AccessGovernanceEngine()


@pytest.fixture
def populated_engine():
    eng = IAMLifecycleEngine()
    eng.provision_joiner("u001", "Alice Chen", "alice@acme.com", "engineering", "Engineer")
    eng.provision_joiner("u002", "Bob Smith", "bob@acme.com", "platform", "Lead Platform Engineer")
    eng.provision_joiner("u003", "Carol Wu", "carol@acme.com", "security", "Security Analyst")
    return eng


class TestSeparationOfDuties:
    def test_sod_detects_maker_checker_violation(self):
        policy = SeparationOfDutiesPolicy()
        violations = policy.check_violations("u001", ["finance:write", "finance:approve"])
        assert len(violations) == 1
        assert "finance:write" in violations[0].conflicting_roles

    def test_sod_no_violation_clean_roles(self):
        policy = SeparationOfDutiesPolicy()
        violations = policy.check_violations("u001", ["repo:read", "infra:read"])
        assert violations == []

    def test_sod_iam_audit_violation(self):
        policy = SeparationOfDutiesPolicy()
        violations = policy.check_violations("u001", ["iam:admin", "audit:read"])
        assert len(violations) == 1
        assert violations[0].rule_name == "SoD:iam:admin+audit:read"


class TestPrivilegedAccessPolicy:
    def test_pam_detects_multiple_admin_roles(self):
        policy = PrivilegedAccessPolicy()
        violations = policy.check_violations(
            "u001", ["cloud:admin", "k8s:admin", "repo:read"]
        )
        assert len(violations) == 1
        assert violations[0].severity == PolicyViolationSeverity.CRITICAL

    def test_pam_single_admin_is_ok(self):
        policy = PrivilegedAccessPolicy()
        violations = policy.check_violations("u001", ["cloud:admin", "repo:read"])
        assert violations == []

    def test_pam_no_admin_clean(self):
        policy = PrivilegedAccessPolicy()
        violations = policy.check_violations("u001", ["repo:read", "finance:read"])
        assert violations == []


class TestPolicyScan:
    def test_scan_returns_all_violations(self, governance):
        # Both SoD and PAM violations
        violations = governance.run_policy_scan(
            "u001", ["cloud:admin", "k8s:admin", "finance:write", "finance:approve"]
        )
        assert len(violations) >= 2

    def test_has_critical_violations_true(self, governance):
        assert governance.has_critical_violations(
            "u001", ["cloud:admin", "k8s:admin"]
        ) is True

    def test_has_critical_violations_false(self, governance):
        assert governance.has_critical_violations(
            "u001", ["repo:read", "infra:read"]
        ) is False


class TestAccessReviewCampaign:
    def test_campaign_created_with_correct_item_count(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-001", "Q2 Access Review",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=30),
        )
        # All identities' roles become entitlement items
        total_roles = sum(len(i.roles) for i in identities)
        assert campaign.total == total_roles

    def test_campaign_scoped_to_department(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-002", "Engineering Review",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=14),
            scope_department="engineering",
        )
        for item in campaign.items:
            identity = populated_engine.get_identity(item.user_id)
            assert identity.department.lower() == "engineering"

    def test_certify_entitlement_records_decision(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-003", "Full Review",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=30),
        )
        first_item = campaign.items[0]
        governance.certify_entitlement(
            "camp-003", first_item.user_id, first_item.role,
            reviewer_id="mgr-001",
            decision=CertificationDecision.CERTIFIED,
            notes="Verified with manager",
        )
        item = next(i for i in campaign.items if i.user_id == first_item.user_id and i.role == first_item.role)
        assert item.decision == CertificationDecision.CERTIFIED
        assert item.reviewer_id == "mgr-001"

    def test_campaign_completion_pct(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-004", "Partial Review",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=30),
        )
        assert campaign.completion_pct == 0.0
        # Certify one item
        first = campaign.items[0]
        governance.certify_entitlement(
            "camp-004", first.user_id, first.role,
            "mgr-001", CertificationDecision.CERTIFIED
        )
        assert campaign.completion_pct > 0.0

    def test_close_campaign_auto_revokes_pending(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-005", "Auto-revoke Test",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=7),
        )
        governance.close_campaign("camp-005")
        assert campaign.is_closed
        assert campaign.pending_count == 0
        # All previously pending are now revoked
        for item in campaign.items:
            assert item.decision != CertificationDecision.PENDING

    def test_revoked_entitlements_returned(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-006", "Revoke Test",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=7),
        )
        first = campaign.items[0]
        governance.certify_entitlement(
            "camp-006", first.user_id, first.role,
            "mgr-001", CertificationDecision.REVOKED
        )
        revoked = governance.get_revoked_entitlements("camp-006")
        assert len(revoked) >= 1

    def test_certify_closed_campaign_raises(self, governance, populated_engine):
        identities = populated_engine.list_active_identities()
        campaign = governance.create_campaign(
            "camp-007", "Closed Test",
            identities=identities,
            due_date=datetime.utcnow() + timedelta(days=7),
        )
        governance.close_campaign("camp-007")
        with pytest.raises(ValueError, match="closed"):
            governance.certify_entitlement(
                "camp-007", campaign.items[0].user_id, campaign.items[0].role,
                "mgr-001", CertificationDecision.CERTIFIED
            )
