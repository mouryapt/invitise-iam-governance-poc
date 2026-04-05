"""
access_governance.py — RBAC policy engine and access certification workflows.

Implements access review campaigns, entitlement certification, and policy
enforcement — aligned to SailPoint/Okta governance patterns for enterprise
identity security programmes.
"""

import logging
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum
from datetime import datetime

logger = logging.getLogger(__name__)


class CertificationDecision(Enum):
    PENDING = "pending"
    CERTIFIED = "certified"
    REVOKED = "revoked"
    ESCALATED = "escalated"


class PolicyViolationSeverity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class EntitlementItem:
    user_id: str
    role: str
    granted_by: str
    granted_at: datetime
    last_reviewed: Optional[datetime] = None
    decision: CertificationDecision = CertificationDecision.PENDING
    reviewer_id: Optional[str] = None
    review_notes: Optional[str] = None


@dataclass
class AccessReviewCampaign:
    campaign_id: str
    name: str
    scope_department: Optional[str]  # None = all departments
    created_at: datetime
    due_date: datetime
    items: list[EntitlementItem] = field(default_factory=list)
    is_closed: bool = False

    @property
    def total(self) -> int:
        return len(self.items)

    @property
    def certified_count(self) -> int:
        return sum(1 for i in self.items if i.decision == CertificationDecision.CERTIFIED)

    @property
    def revoked_count(self) -> int:
        return sum(1 for i in self.items if i.decision == CertificationDecision.REVOKED)

    @property
    def pending_count(self) -> int:
        return sum(1 for i in self.items if i.decision == CertificationDecision.PENDING)

    @property
    def completion_pct(self) -> float:
        if not self.items:
            return 100.0
        reviewed = sum(1 for i in self.items if i.decision != CertificationDecision.PENDING)
        return (reviewed / len(self.items)) * 100


@dataclass
class PolicyViolation:
    rule_name: str
    user_id: str
    conflicting_roles: list[str]
    severity: PolicyViolationSeverity
    description: str
    detected_at: datetime


class SeparationOfDutiesPolicy:
    """
    Enforces Separation of Duties (SoD) — prevents toxic combinations of entitlements.
    Common in financial services to prevent fraud and meet SOX/GDPR compliance.
    """

    # Pairs of roles that MUST NOT coexist on the same identity
    CONFLICTING_PAIRS: list[tuple[str, str]] = [
        ("finance:write", "finance:approve"),     # Maker/checker separation
        ("iam:admin", "audit:read"),               # IAM admin should not self-audit
        ("cloud:admin", "billing:approve"),        # Cloud admin / cost approval SoD
        ("k8s:admin", "infra:admin"),              # Excessive infrastructure privilege
        ("hr:admin", "payroll:approve"),           # HR data + payroll approval SoD
    ]

    def check_violations(self, user_id: str, roles: list[str]) -> list[PolicyViolation]:
        violations = []
        role_set = set(roles)
        for r1, r2 in self.CONFLICTING_PAIRS:
            if r1 in role_set and r2 in role_set:
                violations.append(PolicyViolation(
                    rule_name=f"SoD:{r1}+{r2}",
                    user_id=user_id,
                    conflicting_roles=[r1, r2],
                    severity=PolicyViolationSeverity.HIGH,
                    description=f"SoD violation: {r1} and {r2} must not coexist",
                    detected_at=datetime.utcnow(),
                ))
        return violations


class PrivilegedAccessPolicy:
    """
    Detects over-privileged access patterns — excessive admin entitlements
    without Just-In-Time (JIT) constraints.
    """

    ADMIN_ROLES: set[str] = {"cloud:admin", "k8s:admin", "infra:admin", "iam:admin", "hr:admin"}
    MAX_ADMIN_ROLES = 1  # No identity should hold more than 1 admin role permanently

    def check_violations(self, user_id: str, roles: list[str]) -> list[PolicyViolation]:
        violations = []
        admin_held = [r for r in roles if r in self.ADMIN_ROLES]
        if len(admin_held) > self.MAX_ADMIN_ROLES:
            violations.append(PolicyViolation(
                rule_name="PAM:ExcessiveAdmin",
                user_id=user_id,
                conflicting_roles=admin_held,
                severity=PolicyViolationSeverity.CRITICAL,
                description=f"Over-privileged: {len(admin_held)} admin roles held simultaneously. Max: {self.MAX_ADMIN_ROLES}",
                detected_at=datetime.utcnow(),
            ))
        return violations


class AccessGovernanceEngine:
    """
    Enterprise access governance — access review campaigns, certification
    workflows, and continuous policy violation detection.
    """

    def __init__(self):
        self._campaigns: dict[str, AccessReviewCampaign] = {}
        self._sod_policy = SeparationOfDutiesPolicy()
        self._pam_policy = PrivilegedAccessPolicy()

    # ── Policy Enforcement ────────────────────────────────────────────────────

    def run_policy_scan(
        self, user_id: str, roles: list[str]
    ) -> list[PolicyViolation]:
        """Run all policy checks against a user's current role set."""
        violations = []
        violations.extend(self._sod_policy.check_violations(user_id, roles))
        violations.extend(self._pam_policy.check_violations(user_id, roles))
        if violations:
            logger.warning(
                f"POLICY_SCAN: {user_id} has {len(violations)} violation(s): "
                f"{[v.rule_name for v in violations]}"
            )
        return violations

    def has_critical_violations(self, user_id: str, roles: list[str]) -> bool:
        violations = self.run_policy_scan(user_id, roles)
        return any(v.severity == PolicyViolationSeverity.CRITICAL for v in violations)

    # ── Access Review Campaigns ───────────────────────────────────────────────

    def create_campaign(
        self,
        campaign_id: str,
        name: str,
        identities: list,  # list[Identity] from iam_lifecycle_engine
        due_date: datetime,
        scope_department: Optional[str] = None,
    ) -> AccessReviewCampaign:
        """Launch an access certification campaign for a set of identities."""
        items = []
        for identity in identities:
            if scope_department and identity.department.lower() != scope_department.lower():
                continue
            for role in identity.roles:
                items.append(EntitlementItem(
                    user_id=identity.user_id,
                    role=role,
                    granted_by="iam-engine",
                    granted_at=identity.created_at or datetime.utcnow(),
                ))

        campaign = AccessReviewCampaign(
            campaign_id=campaign_id,
            name=name,
            scope_department=scope_department,
            created_at=datetime.utcnow(),
            due_date=due_date,
            items=items,
        )
        self._campaigns[campaign_id] = campaign
        logger.info(
            f"CAMPAIGN_CREATED: {campaign_id} — {len(items)} entitlements to review"
        )
        return campaign

    def certify_entitlement(
        self,
        campaign_id: str,
        user_id: str,
        role: str,
        reviewer_id: str,
        decision: CertificationDecision,
        notes: Optional[str] = None,
    ) -> EntitlementItem:
        """Record a reviewer's certification decision for a specific entitlement."""
        campaign = self._get_campaign(campaign_id)
        if campaign.is_closed:
            raise ValueError(f"Campaign {campaign_id} is closed")

        item = next(
            (i for i in campaign.items if i.user_id == user_id and i.role == role),
            None
        )
        if not item:
            raise KeyError(f"No entitlement found for {user_id}/{role} in campaign {campaign_id}")

        item.decision = decision
        item.reviewer_id = reviewer_id
        item.review_notes = notes
        item.last_reviewed = datetime.utcnow()

        logger.info(f"CERT_DECISION: {campaign_id} — {user_id}/{role} → {decision.value} by {reviewer_id}")
        return item

    def close_campaign(self, campaign_id: str) -> AccessReviewCampaign:
        """Close a campaign — pending items are treated as auto-certified (configurable)."""
        campaign = self._get_campaign(campaign_id)
        # Auto-revoke any still-pending items (zero-trust default)
        for item in campaign.items:
            if item.decision == CertificationDecision.PENDING:
                item.decision = CertificationDecision.REVOKED
                item.review_notes = "Auto-revoked: not reviewed before campaign close"
        campaign.is_closed = True
        logger.info(
            f"CAMPAIGN_CLOSED: {campaign_id} — certified: {campaign.certified_count}, "
            f"revoked: {campaign.revoked_count}"
        )
        return campaign

    def get_revoked_entitlements(self, campaign_id: str) -> list[EntitlementItem]:
        """Return all revoked entitlements from a campaign (for deprovisioning)."""
        campaign = self._get_campaign(campaign_id)
        return [i for i in campaign.items if i.decision == CertificationDecision.REVOKED]

    def get_campaign(self, campaign_id: str) -> AccessReviewCampaign:
        return self._get_campaign(campaign_id)

    # ── Internal ─────────────────────────────────────────────────────────────

    def _get_campaign(self, campaign_id: str) -> AccessReviewCampaign:
        campaign = self._campaigns.get(campaign_id)
        if not campaign:
            raise KeyError(f"Campaign {campaign_id} not found")
        return campaign
