# invitise-iam-governance-poc

IAM Governance Platform POC: Joiner/Mover/Leaver lifecycle engine, RBAC policy enforcement, and access certification workflows for enterprise identity security in financial services.

## What This Demonstrates

- **JML Lifecycle Engine**: Complete Joiner/Mover/Leaver workflows with automated role provisioning, department transition deltas, and identity deprovisioning
- **RBAC Policy Engine**: Department-scoped role assignments with least-privilege defaults and elevated-title detection
- **Access Certification**: Campaign-based entitlement review workflows with reviewer decisions and auto-revoke on close
- **Separation of Duties (SoD)**: Policy enforcement detecting toxic role combinations (maker/checker, IAM admin/auditor, cloud admin/billing)
- **PAM Governance**: Over-privilege detection — prevents multiple admin role accumulation

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    IAM Governance Platform                   │
│  ┌──────────────────────┐  ┌──────────────────────────────┐  │
│  │  IAMLifecycleEngine  │  │  AccessGovernanceEngine      │  │
│  │  • provision_joiner  │  │  • run_policy_scan (SoD+PAM) │  │
│  │  • process_mover     │  │  • create_campaign            │  │
│  │  • deprovision_leaver│  │  • certify_entitlement        │  │
│  │  • suspend/reinstate │  │  • close_campaign (auto-revoke)│  │
│  └──────────────────────┘  └──────────────────────────────┘  │
│               │                          │                    │
│  ┌────────────▼──────────────────────────▼──────────┐        │
│  │                  RolePolicy                       │        │
│  │  Department → Entitlements  |  SoD Conflict Rules │        │
│  └───────────────────────────────────────────────────┘        │
└─────────────────────────────────────────────────────────────┘
```

## Files

- `iam_lifecycle_engine.py` — JML workflow engine with audit logging
- `access_governance.py` — RBAC policy engine, SoD/PAM checks, access review campaigns
- `tests/` — 30+ tests covering all lifecycle paths and policy scenarios

## Test Coverage

```bash
pytest tests/ -v
# 30+ tests: JML workflows, SoD violations, PAM checks, access certification
```

## IAM Platform Integration Patterns

This POC demonstrates patterns compatible with:
- **Okta**: SCIM provisioning webhooks → `provision_joiner()` / `deprovision_leaver()`
- **SailPoint IIQ**: Access request fulfilment → `process_mover()` role delta
- **Azure AD / Entra ID**: Group-based RBAC → department role assignments
- **SoD Enforcement**: Compatible with SAP GRC / SailPoint Compliance Manager patterns
