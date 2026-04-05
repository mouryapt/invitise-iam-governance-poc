"""
iam_lifecycle_engine.py — Enterprise IAM Joiner/Mover/Leaver (JML) lifecycle automation.

Implements identity lifecycle workflows: provisioning, role transitions, and
deprovisioning with audit logging — mimicking Okta/SailPoint JML patterns.
"""

import logging
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum
from datetime import datetime

logger = logging.getLogger(__name__)


class IdentityStatus(Enum):
    PENDING = "pending"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DEPROVISIONED = "deprovisioned"


class LifecycleEvent(Enum):
    JOINER = "joiner"
    MOVER = "mover"
    LEAVER = "leaver"
    SUSPEND = "suspend"
    REINSTATE = "reinstate"


@dataclass
class Identity:
    user_id: str
    display_name: str
    email: str
    department: str
    job_title: str
    manager_id: Optional[str] = None
    status: IdentityStatus = IdentityStatus.PENDING
    roles: list[str] = field(default_factory=list)
    created_at: Optional[datetime] = None
    last_modified: Optional[datetime] = None

    def is_active(self) -> bool:
        return self.status == IdentityStatus.ACTIVE

    def has_role(self, role: str) -> bool:
        return role in self.roles


@dataclass
class AuditLogEntry:
    timestamp: datetime
    user_id: str
    event: LifecycleEvent
    actor: str
    details: str
    previous_state: Optional[dict] = None
    new_state: Optional[dict] = None


class RolePolicy:
    """Maps departments and job titles to default entitlement sets."""

    DEPARTMENT_ROLES: dict[str, list[str]] = {
        "engineering": ["repo:read", "repo:write", "infra:read", "k8s:deploy"],
        "platform": ["repo:read", "repo:write", "infra:admin", "k8s:admin", "cloud:admin"],
        "security": ["repo:read", "audit:read", "iam:read", "siem:admin"],
        "finance": ["repo:read", "finance:read", "finance:write"],
        "hr": ["repo:read", "hr:admin", "identity:read"],
        "operations": ["repo:read", "infra:read", "ops:write"],
    }

    ELEVATED_TITLES: set[str] = {
        "lead", "principal", "architect", "manager", "director", "head of", "vp", "cto", "ciso"
    }

    @classmethod
    def get_default_roles(cls, department: str, job_title: str) -> list[str]:
        dept_roles = cls.DEPARTMENT_ROLES.get(department.lower(), ["repo:read"])
        title_lower = job_title.lower()
        if any(t in title_lower for t in cls.ELEVATED_TITLES):
            dept_roles = dept_roles + ["mgmt:read"]
        return list(set(dept_roles))

    @classmethod
    def get_mover_delta(
        cls, old_department: str, new_department: str, job_title: str
    ) -> tuple[list[str], list[str]]:
        """Returns (roles_to_add, roles_to_remove) for a department move."""
        old_roles = set(cls.get_default_roles(old_department, job_title))
        new_roles = set(cls.get_default_roles(new_department, job_title))
        return list(new_roles - old_roles), list(old_roles - new_roles)


class IAMLifecycleEngine:
    """
    Core JML lifecycle engine.

    Handles joiner provisioning, mover transitions, and leaver deprovisioning
    with full audit trail — compatible with Okta, SailPoint, and Azure AD
    integration patterns.
    """

    def __init__(self, role_policy: Optional[RolePolicy] = None):
        self._identities: dict[str, Identity] = {}
        self._audit_log: list[AuditLogEntry] = []
        self._role_policy = role_policy or RolePolicy()

    # ── Joiner ──────────────────────────────────────────────────────────────

    def provision_joiner(
        self, user_id: str, display_name: str, email: str,
        department: str, job_title: str,
        manager_id: Optional[str] = None,
        actor: str = "iam-engine",
    ) -> Identity:
        """Provision a new identity (Joiner workflow)."""
        if user_id in self._identities:
            raise ValueError(f"Identity {user_id} already exists")

        roles = self._role_policy.get_default_roles(department, job_title)
        now = datetime.utcnow()
        identity = Identity(
            user_id=user_id,
            display_name=display_name,
            email=email,
            department=department,
            job_title=job_title,
            manager_id=manager_id,
            status=IdentityStatus.ACTIVE,
            roles=roles,
            created_at=now,
            last_modified=now,
        )
        self._identities[user_id] = identity
        self._audit(
            user_id=user_id,
            event=LifecycleEvent.JOINER,
            actor=actor,
            details=f"Provisioned {display_name} in {department} with {len(roles)} roles",
            new_state={"status": identity.status.value, "roles": roles},
        )
        logger.info(f"JOINER: {user_id} ({display_name}) provisioned with roles {roles}")
        return identity

    # ── Mover ───────────────────────────────────────────────────────────────

    def process_mover(
        self, user_id: str, new_department: str,
        new_job_title: Optional[str] = None,
        new_manager_id: Optional[str] = None,
        actor: str = "iam-engine",
    ) -> Identity:
        """Process a role/department move (Mover workflow) with role delta."""
        identity = self._get_or_raise(user_id)
        if not identity.is_active():
            raise ValueError(f"Identity {user_id} is not active; cannot process mover")

        prev_state = {
            "department": identity.department,
            "job_title": identity.job_title,
            "roles": list(identity.roles),
        }

        new_title = new_job_title or identity.job_title
        to_add, to_remove = self._role_policy.get_mover_delta(
            identity.department, new_department, new_title
        )

        # Apply delta
        current = set(identity.roles)
        current.update(to_add)
        current -= set(to_remove)
        identity.roles = list(current)
        identity.department = new_department
        identity.job_title = new_title
        if new_manager_id:
            identity.manager_id = new_manager_id
        identity.last_modified = datetime.utcnow()

        self._audit(
            user_id=user_id,
            event=LifecycleEvent.MOVER,
            actor=actor,
            details=f"Moved to {new_department}: +{to_add} -{to_remove}",
            previous_state=prev_state,
            new_state={"department": new_department, "roles": identity.roles},
        )
        logger.info(f"MOVER: {user_id} moved to {new_department} (+{to_add}, -{to_remove})")
        return identity

    # ── Leaver ──────────────────────────────────────────────────────────────

    def deprovision_leaver(
        self, user_id: str, actor: str = "iam-engine"
    ) -> Identity:
        """Revoke all access and deprovision identity (Leaver workflow)."""
        identity = self._get_or_raise(user_id)
        prev_state = {"status": identity.status.value, "roles": list(identity.roles)}

        identity.roles = []
        identity.status = IdentityStatus.DEPROVISIONED
        identity.last_modified = datetime.utcnow()

        self._audit(
            user_id=user_id,
            event=LifecycleEvent.LEAVER,
            actor=actor,
            details=f"Deprovisioned — all {len(prev_state['roles'])} roles revoked",
            previous_state=prev_state,
            new_state={"status": identity.status.value, "roles": []},
        )
        logger.info(f"LEAVER: {user_id} deprovisioned — all roles revoked")
        return identity

    # ── Suspend / Reinstate ─────────────────────────────────────────────────

    def suspend_identity(self, user_id: str, reason: str, actor: str = "iam-engine") -> Identity:
        identity = self._get_or_raise(user_id)
        if identity.status != IdentityStatus.ACTIVE:
            raise ValueError(f"Cannot suspend non-active identity {user_id}")
        prev_roles = list(identity.roles)
        identity.status = IdentityStatus.SUSPENDED
        identity.roles = []
        identity.last_modified = datetime.utcnow()
        self._audit(
            user_id=user_id,
            event=LifecycleEvent.SUSPEND,
            actor=actor,
            details=f"Suspended: {reason}. Roles held: {prev_roles}",
            previous_state={"status": "active", "roles": prev_roles},
            new_state={"status": "suspended", "roles": []},
        )
        return identity

    def reinstate_identity(self, user_id: str, actor: str = "iam-engine") -> Identity:
        identity = self._get_or_raise(user_id)
        if identity.status != IdentityStatus.SUSPENDED:
            raise ValueError(f"Cannot reinstate non-suspended identity {user_id}")
        restored_roles = self._role_policy.get_default_roles(
            identity.department, identity.job_title
        )
        identity.status = IdentityStatus.ACTIVE
        identity.roles = restored_roles
        identity.last_modified = datetime.utcnow()
        self._audit(
            user_id=user_id,
            event=LifecycleEvent.REINSTATE,
            actor=actor,
            details=f"Reinstated with {len(restored_roles)} roles",
            new_state={"status": "active", "roles": restored_roles},
        )
        return identity

    # ── Query ────────────────────────────────────────────────────────────────

    def get_identity(self, user_id: str) -> Optional[Identity]:
        return self._identities.get(user_id)

    def get_audit_log(self, user_id: Optional[str] = None) -> list[AuditLogEntry]:
        if user_id:
            return [e for e in self._audit_log if e.user_id == user_id]
        return list(self._audit_log)

    def list_active_identities(self) -> list[Identity]:
        return [i for i in self._identities.values() if i.is_active()]

    def identities_by_department(self, department: str) -> list[Identity]:
        return [i for i in self._identities.values()
                if i.department.lower() == department.lower()]

    # ── Internal ─────────────────────────────────────────────────────────────

    def _get_or_raise(self, user_id: str) -> Identity:
        identity = self._identities.get(user_id)
        if not identity:
            raise KeyError(f"Identity {user_id} not found")
        return identity

    def _audit(
        self, user_id: str, event: LifecycleEvent, actor: str, details: str,
        previous_state: Optional[dict] = None,
        new_state: Optional[dict] = None,
    ) -> None:
        self._audit_log.append(AuditLogEntry(
            timestamp=datetime.utcnow(),
            user_id=user_id,
            event=event,
            actor=actor,
            details=details,
            previous_state=previous_state,
            new_state=new_state,
        ))
