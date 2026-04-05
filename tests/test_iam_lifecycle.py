"""Tests for iam_lifecycle_engine.py — IAM JML lifecycle workflows."""

import pytest
from datetime import datetime
from iam_lifecycle_engine import (
    IAMLifecycleEngine, IdentityStatus, LifecycleEvent, RolePolicy
)


@pytest.fixture
def engine():
    return IAMLifecycleEngine()


@pytest.fixture
def active_engineer(engine):
    return engine.provision_joiner(
        user_id="u001",
        display_name="Alice Chen",
        email="alice.chen@acme.com",
        department="engineering",
        job_title="Software Engineer",
        actor="hr-system",
    )


class TestJoinerWorkflow:
    def test_joiner_creates_active_identity(self, engine):
        identity = engine.provision_joiner(
            "u100", "Bob Smith", "bob@acme.com", "platform", "Platform Engineer"
        )
        assert identity.status == IdentityStatus.ACTIVE
        assert identity.is_active()

    def test_joiner_assigns_department_roles(self, engine):
        identity = engine.provision_joiner(
            "u101", "Carol Wu", "carol@acme.com", "security", "Security Analyst"
        )
        assert "audit:read" in identity.roles
        assert "iam:read" in identity.roles

    def test_joiner_elevated_title_adds_mgmt_role(self, engine):
        identity = engine.provision_joiner(
            "u102", "Dave Lee", "dave@acme.com", "engineering", "Lead Engineer"
        )
        assert "mgmt:read" in identity.roles

    def test_joiner_duplicate_raises_error(self, engine, active_engineer):
        with pytest.raises(ValueError, match="already exists"):
            engine.provision_joiner(
                "u001", "Duplicate", "dup@acme.com", "engineering", "Engineer"
            )

    def test_joiner_audit_log_recorded(self, engine, active_engineer):
        log = engine.get_audit_log("u001")
        assert len(log) == 1
        assert log[0].event == LifecycleEvent.JOINER
        assert log[0].actor == "hr-system"


class TestMoverWorkflow:
    def test_mover_updates_department(self, engine, active_engineer):
        identity = engine.process_mover("u001", "security")
        assert identity.department == "security"

    def test_mover_adds_new_department_roles(self, engine, active_engineer):
        identity = engine.process_mover("u001", "security")
        assert "siem:admin" in identity.roles

    def test_mover_removes_old_only_roles(self, engine, active_engineer):
        # Engineering has k8s:deploy; security does not
        pre_roles = set(active_engineer.roles)
        identity = engine.process_mover("u001", "finance")
        post_roles = set(identity.roles)
        # k8s:deploy should be removed (engineering-specific)
        assert "k8s:deploy" not in post_roles

    def test_mover_on_inactive_raises_error(self, engine, active_engineer):
        engine.deprovision_leaver("u001")
        with pytest.raises(ValueError, match="not active"):
            engine.process_mover("u001", "security")

    def test_mover_audit_log(self, engine, active_engineer):
        engine.process_mover("u001", "platform", actor="manager-portal")
        log = engine.get_audit_log("u001")
        assert any(e.event == LifecycleEvent.MOVER for e in log)


class TestLeaverWorkflow:
    def test_leaver_sets_deprovisioned_status(self, engine, active_engineer):
        identity = engine.deprovision_leaver("u001")
        assert identity.status == IdentityStatus.DEPROVISIONED

    def test_leaver_revokes_all_roles(self, engine, active_engineer):
        assert len(active_engineer.roles) > 0
        identity = engine.deprovision_leaver("u001")
        assert identity.roles == []

    def test_leaver_audit_log(self, engine, active_engineer):
        engine.deprovision_leaver("u001", actor="offboarding-bot")
        log = engine.get_audit_log("u001")
        assert any(e.event == LifecycleEvent.LEAVER for e in log)


class TestSuspendReinstate:
    def test_suspend_clears_roles(self, engine, active_engineer):
        identity = engine.suspend_identity("u001", reason="Security investigation")
        assert identity.status == IdentityStatus.SUSPENDED
        assert identity.roles == []

    def test_reinstate_restores_roles(self, engine, active_engineer):
        engine.suspend_identity("u001", reason="Policy breach")
        identity = engine.reinstate_identity("u001")
        assert identity.status == IdentityStatus.ACTIVE
        assert len(identity.roles) > 0

    def test_suspend_active_only(self, engine, active_engineer):
        engine.deprovision_leaver("u001")
        with pytest.raises(ValueError, match="Cannot suspend"):
            engine.suspend_identity("u001", reason="test")

    def test_reinstate_suspended_only(self, engine, active_engineer):
        with pytest.raises(ValueError, match="Cannot reinstate"):
            engine.reinstate_identity("u001")


class TestRolePolicy:
    def test_platform_team_gets_admin_roles(self):
        roles = RolePolicy.get_default_roles("platform", "Platform Engineer")
        assert "infra:admin" in roles
        assert "k8s:admin" in roles

    def test_mover_delta_correct(self):
        to_add, to_remove = RolePolicy.get_mover_delta("engineering", "security", "Analyst")
        assert "siem:admin" in to_add

    def test_unknown_department_gets_read_only(self):
        roles = RolePolicy.get_default_roles("unknown_dept", "Intern")
        assert roles == ["repo:read"]
