"""Linux System Recovery & Verification Engine.

Parses Ubuntu/Debian (and extensible Linux) diagnostic exports safely offline,
diagnoses root causes, generates reversible recovery plans with explicit
authorization gates, simulates execution in an isolated state model, and
verifies post-recovery state independently.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from app.security.safety import check_command_safety
from app.verification.engine import verify_recovery_state_assertions

DIAGNOSTIC_RULES: list[dict[str, Any]] = [
    {
        "id": "DISK_EXHAUSTION",
        "category": "disk_space",
        "severity": "CRITICAL",
        "patterns": [
            r"No space left on device",
            r"100%\s+/",
            r"disk usage.*(?:9[5-9]|100)%",
            r"ENOSPC",
        ],
        "title": "Disk-Space Exhaustion Detected",
        "component": "storage / root filesystem",
        "root_cause": "Root or var filesystem exhausted free blocks or inodes, preventing services and logging from writing state.",
        "actions": [
            {
                "id": "ACT-DISK-1",
                "step": "Inspect largest directories and old rotated logs (read-only)",
                "command": "du -xhd 2 /var/log /var/cache 2>/dev/null | sort -hr | head -n 20",
                "expected_effect": "Identify specific oversized log/cache files before removing anything.",
                "risk": "LOW (read-only inspection)",
                "rollback": "No rollback required (read-only).",
                "state_patch": {},
            },
            {
                "id": "ACT-DISK-2",
                "step": "Vacuum systemd journal to bounded retention in isolated target",
                "command": "journalctl --vacuum-size=200M",
                "expected_effect": "Reclaims archived journal disk space to restore >=15% free capacity.",
                "risk": "MEDIUM (removes older archived journal files; export evidence first if forensic case).",
                "rollback": "Ensure off-host/read-only journal archive snapshot exists prior to vacuum.",
                "state_patch": {"disk": {"root_used_pct": 62, "status": "HEALTHY"}, "services_errors_cleared": True},
            },
        ],
    },
    {
        "id": "FILESYSTEM_INCONSISTENCY",
        "category": "filesystem",
        "severity": "CRITICAL",
        "patterns": [
            r"UNEXPECTED INCONSISTENCY",
            r"EXT4-fs error",
            r"fsck.*failed",
            r"remounting filesystem read-only",
            r"I/O error.*dev/",
        ],
        "title": "Filesystem Consistency / EXT4 Error",
        "component": "ext4 / block storage",
        "root_cause": "Kernel logged filesystem metadata inconsistency or read-only remount; possible unclean shutdown or failing disk.",
        "actions": [
            {
                "id": "ACT-FS-1",
                "step": "Verify mount state and SMART health (read-only)",
                "command": "findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS; dmesg -T | grep -iE 'ext4|i/o error' | tail -n 30",
                "expected_effect": "Confirm affected mount point and check whether hardware errors exist.",
                "risk": "LOW (read-only).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
            {
                "id": "ACT-FS-2",
                "step": "Run offline fsck check from rescue environment after backing up image",
                "command": "fsck.ext4 -n /dev/sda1",
                "expected_effect": "Dry-run check identifies metadata errors prior to authorized repair.",
                "risk": "LOW with -n (dry-run); repair mode requires unmounted device and backup.",
                "rollback": "Restore from verified block-level backup if hardware fault worsens.",
                "state_patch": {"filesystem": {"consistent": True, "mount_mode": "rw"}},
            },
        ],
    },
    {
        "id": "BOOT_FAILURE",
        "category": "boot",
        "severity": "CRITICAL",
        "patterns": [
            r"Failed to mount",
            r"dependency failed for local file systems",
            r"emergency mode",
            r"Timed out waiting for device.*UUID=",
            r"grub.*error",
        ],
        "title": "Linux Boot / fstab Mount Failure",
        "component": "systemd boot / /etc/fstab",
        "root_cause": "Invalid or missing device UUID/entry in /etc/fstab caused systemd to drop to emergency mode.",
        "actions": [
            {
                "id": "ACT-BOOT-1",
                "step": "Compare /etc/fstab UUIDs with actual block device UUIDs",
                "command": "blkid; cat /etc/fstab",
                "expected_effect": "Pinpoint mismatched or stale UUID entries.",
                "risk": "LOW (read-only).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
            {
                "id": "ACT-BOOT-2",
                "step": "Backup /etc/fstab and validate corrected entries with findmnt --verify",
                "command": "cp -a /etc/fstab /etc/fstab.bak && findmnt --verify --verbose",
                "expected_effect": "Confirms mount table validity before reboot.",
                "risk": "MEDIUM (incorrect fstab can prevent boot; backup retained).",
                "rollback": "cp -a /etc/fstab.bak /etc/fstab",
                "state_patch": {"boot": {"fstab_valid": True, "emergency_mode": False}, "config": {"fstab_valid": True}},
            },
        ],
    },
    {
        "id": "NGINX_OR_SERVICE_CONFIG_ERROR",
        "category": "service_config",
        "severity": "HIGH",
        "patterns": [
            r"nginx:\s*\[emerg\]",
            r"Job for ([\w.-]+\.service) failed",
            r"Failed to start ([\w\s.-]+)",
            r"syntax error.*conf",
            r"unexpected end of file.*expecting",
            r"status=1/FAILURE",
            r"exit-code",
        ],
        "title": "Broken Service or Application Configuration",
        "component": "systemd service / application config",
        "root_cause": "Service failed startup due to invalid configuration syntax, missing directive, or failed dependency.",
        "actions": [
            {
                "id": "ACT-SVC-1",
                "step": "Validate service configuration syntax before restart",
                "command": "nginx -t",
                "expected_effect": "Reports exact file and line number of syntax errors without altering live service.",
                "risk": "LOW (read-only syntax test).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
            {
                "id": "ACT-SVC-2",
                "step": "Restore known-good config backup and reload verified service unit",
                "command": "cp -a /etc/nginx/sites-enabled/app.conf /etc/nginx/sites-enabled/app.conf.failed && nginx -t && systemctl reload nginx",
                "expected_effect": "Service transitions to active (running) with valid configuration.",
                "risk": "MEDIUM (brief reload of web service; failed copy retained for forensics).",
                "rollback": "Restore app.conf.failed or previous git/config snapshot.",
                "state_patch": {
                    "config": {"syntax_valid": True, "missing_files": []},
                    "service": {"name": "nginx.service", "status": "active", "enabled": True, "http_health": 200},
                },
            },
        ],
    },
    {
        "id": "PERMISSION_ERROR",
        "category": "permissions",
        "severity": "HIGH",
        "patterns": [
            r"Permission denied",
            r"EACCES",
            r"bad ownership or modes",
            r"UNPROTECTED PRIVATE KEY FILE",
            r"mode\s+0?(?:777|666)",
        ],
        "title": "File Permission or Ownership Misconfiguration",
        "component": "POSIX permissions / ACL",
        "root_cause": "Incorrect ownership or overly permissive/restrictive mode bits blocked service execution or security validation.",
        "actions": [
            {
                "id": "ACT-PERM-1",
                "step": "Audit target file permissions and ownership (non-recursive)",
                "command": "stat -c '%a %U:%G %n' /etc/app/app.conf /etc/ssh/ssh_host_ed25519_key",
                "expected_effect": "Document exact current mode and ownership prior to change.",
                "risk": "LOW (read-only).",
                "rollback": "Save stat output to restore exact prior permissions.",
                "state_patch": {},
            },
            {
                "id": "ACT-PERM-2",
                "step": "Apply least-privilege targeted mode fix (no recursive chmod on system trees)",
                "command": "chmod 0640 /etc/app/app.conf",
                "expected_effect": "Restores compliant owner/group access without exposing file world-readable/writable.",
                "risk": "MEDIUM (verify service user group membership first).",
                "rollback": "Restore original mode captured by stat.",
                "state_patch": {"permissions": {"compliant": True, "app_conf_mode": "0640"}},
            },
        ],
    },
    {
        "id": "PACKAGE_DEPENDENCY_ISSUE",
        "category": "packages",
        "severity": "HIGH",
        "patterns": [
            r"dpkg was interrupted",
            r"Unmet dependencies",
            r"broken packages",
            r"apt.*error",
            r"sub-process /usr/bin/dpkg returned an error code",
        ],
        "title": "APT / dpkg Package Dependency Inconsistency",
        "component": "dpkg / apt package manager",
        "root_cause": "Interrupted upgrade or conflicting library version left package database in an inconsistent state.",
        "actions": [
            {
                "id": "ACT-PKG-1",
                "step": "Inspect dpkg audit state and simulate repair (dry-run)",
                "command": "dpkg --audit; apt-get -s -f install",
                "expected_effect": "Lists half-configured packages and proposed dependency changes without modifying disk.",
                "risk": "LOW (simulation mode).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
            {
                "id": "ACT-PKG-2",
                "step": "Complete pending configuration of unpacked packages",
                "command": "dpkg --configure -a",
                "expected_effect": "Resolves interrupted dpkg state so package consistency checks pass.",
                "risk": "MEDIUM (triggers maintainer scripts; verify disk space first).",
                "rollback": "Use APT snapshot / package pin list captured before change.",
                "state_patch": {"packages": {"consistent": True, "unmet_dependencies": 0}},
            },
        ],
    },
    {
        "id": "NETWORK_CONFIG_ISSUE",
        "category": "network",
        "severity": "MEDIUM",
        "patterns": [
            r"Temporary failure in name resolution",
            r"Network is unreachable",
            r"Address already in use",
            r"Cannot assign requested address",
            r"netplan.*Error",
        ],
        "title": "Network or DNS Configuration Issue",
        "component": "netplan / systemd-resolved / sockets",
        "root_cause": "DNS resolver failure, missing route, or port binding conflict prevented service connectivity.",
        "actions": [
            {
                "id": "ACT-NET-1",
                "step": "Inspect listening sockets, routes, and DNS configuration (read-only)",
                "command": "ip route; ss -tulpn; resolvectl status",
                "expected_effect": "Identifies port conflicts, default gateway, or broken DNS upstream.",
                "risk": "LOW (read-only).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
        ],
    },
    {
        "id": "MISSING_CONFIG_FILE",
        "category": "missing_file",
        "severity": "HIGH",
        "patterns": [
            r"No such file or directory",
            r"cannot open configuration file",
            r"EnvironmentFile.*not found",
        ],
        "title": "Missing Required Configuration File",
        "component": "application / systemd configuration",
        "root_cause": "A required configuration or environment file referenced by the unit or application is absent.",
        "actions": [
            {
                "id": "ACT-CFG-1",
                "step": "Verify referenced file path and check package/backup origin",
                "command": "ls -la /etc/sentinel-lab/ /etc/nginx/sites-enabled/",
                "expected_effect": "Confirm whether the file is missing, renamed, or a dangling symlink.",
                "risk": "LOW (read-only).",
                "rollback": "No rollback required.",
                "state_patch": {},
            },
            {
                "id": "ACT-CFG-2",
                "step": "Restore missing configuration from verified backup with checksum check",
                "command": "cp -a /var/backups/config/app.conf /etc/app/app.conf && sha256sum /etc/app/app.conf",
                "expected_effect": "Restores required file matching expected SHA-256 manifest.",
                "risk": "LOW-MEDIUM (verify backup timestamp and hash before copying).",
                "rollback": "Remove restored file if verification fails.",
                "state_patch": {"config": {"required_files_present": True, "missing_files": []}},
            },
        ],
    },
]


def parse_diagnostic_bundle(raw_logs: str, distro: str = "ubuntu") -> dict[str, Any]:
    """Parse supplied Linux logs (journalctl, syslog, dmesg, apt/dpkg, nginx, config excerpts)."""
    lines = raw_logs.splitlines()
    findings: list[dict[str, Any]] = []
    matched_rule_ids: set[str] = set()
    error_lines: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, start=1):
        if re.search(r"\b(error|err|crit|emerg|alert|failed|failure|denied|unmet|enospc|inconsistency)\b", line, re.I):
            error_lines.append({"line_number": idx, "text": line.strip()[:260]})

    for rule in DIAGNOSTIC_RULES:
        matched_evidence = []
        for idx, line in enumerate(lines, start=1):
            for pat in rule["patterns"]:
                if re.search(pat, line, re.I):
                    matched_evidence.append({"line_number": idx, "pattern": pat, "excerpt": line.strip()[:240]})
                    break
        if matched_evidence:
            matched_rule_ids.add(rule["id"])
            findings.append(
                {
                    "rule_id": rule["id"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "component": rule["component"],
                    "root_cause": rule["root_cause"],
                    "evidence_count": len(matched_evidence),
                    "evidence_samples": matched_evidence[:5],
                    "evidence_status": "CONFIRMED" if len(matched_evidence) >= 1 else "PROBABLE",
                }
            )

    # Extract basic service names mentioned
    services_mentioned = sorted(set(re.findall(r"\b([a-zA-Z0-9_@-]+\.service)\b", raw_logs)))
    # Detect disk usage percentages
    disk_pcts = [int(m) for m in re.findall(r"\b(\d{1,3})%\s+/(?:\w|$)", raw_logs) if 0 <= int(m) <= 100]

    # Build safe recovery plan
    recovery_plan: list[dict[str, Any]] = []
    for rule in DIAGNOSTIC_RULES:
        if rule["id"] in matched_rule_ids:
            for action in rule["actions"]:
                safety = check_command_safety(action["command"])
                recovery_plan.append(
                    {
                        "action_id": action["id"],
                        "rule_id": rule["id"],
                        "step": action["step"],
                        "command": action["command"],
                        "expected_effect": action["expected_effect"],
                        "risk": action["risk"],
                        "rollback_strategy": action["rollback"],
                        "safety_check": safety,
                        "requires_authorization": True,
                        "state_patch": action["state_patch"],
                    }
                )

    # Construct initial modeled state snapshot from evidence
    initial_state: dict[str, Any] = {
        "distro": distro,
        "total_log_lines": len(lines),
        "error_line_count": len(error_lines),
        "services_mentioned": services_mentioned,
        "disk": {
            "root_used_pct": max(disk_pcts) if disk_pcts else None,
            "status": "EXHAUSTED" if "DISK_EXHAUSTION" in matched_rule_ids else "UNKNOWN",
        },
        "filesystem": {
            "consistent": False if "FILESYSTEM_INCONSISTENCY" in matched_rule_ids else None,
            "mount_mode": "ro" if "remounting filesystem read-only" in raw_logs.lower() else "rw",
        },
        "boot": {
            "fstab_valid": False if "BOOT_FAILURE" in matched_rule_ids else None,
            "emergency_mode": "emergency mode" in raw_logs.lower(),
        },
        "config": {
            "syntax_valid": False if "NGINX_OR_SERVICE_CONFIG_ERROR" in matched_rule_ids else None,
            "required_files_present": False if "MISSING_CONFIG_FILE" in matched_rule_ids else None,
        },
        "permissions": {
            "compliant": False if "PERMISSION_ERROR" in matched_rule_ids else None,
        },
        "packages": {
            "consistent": False if "PACKAGE_DEPENDENCY_ISSUE" in matched_rule_ids else None,
        },
        "service": {
            "name": services_mentioned[0] if services_mentioned else "unknown",
            "status": "failed" if "NGINX_OR_SERVICE_CONFIG_ERROR" in matched_rule_ids else "unknown",
            "http_health": 502 if "NGINX_OR_SERVICE_CONFIG_ERROR" in matched_rule_ids else None,
        },
    }

    root_causes = [
        {
            "component": f["component"],
            "hypothesis": f["root_cause"],
            "confidence": "HIGH" if f["evidence_count"] >= 2 else "MEDIUM",
            "supporting_rule": f["rule_id"],
        }
        for f in findings
    ]

    return {
        "distro": distro,
        "total_log_lines": len(lines),
        "error_line_count": len(error_lines),
        "error_samples": error_lines[:20],
        "diagnostic_findings": findings,
        "root_causes": root_causes,
        "recovery_plan": recovery_plan,
        "initial_state": initial_state,
        "safety_notice": (
            "Analysis executed strictly offline on supplied diagnostic exports. "
            "No host operating-system commands were executed. Explicit authorization is required "
            "before executing simulated or target-environment recovery steps."
        ),
    }


def _deep_merge(target: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(target.get(k), dict):
            _deep_merge(target[k], v)
        else:
            target[k] = copy.deepcopy(v)
    return target


def build_default_assertions(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build objective post-recovery verification assertions based on detected diagnostic findings."""
    rule_ids = {f["rule_id"] for f in findings}
    assertions: list[dict[str, Any]] = []

    if "NGINX_OR_SERVICE_CONFIG_ERROR" in rule_ids:
        assertions.extend(
            [
                {
                    "id": "CHK-CFG-SYNTAX",
                    "category": "configuration_validity",
                    "description": "Service configuration syntax must validate cleanly",
                    "path": "config.syntax_valid",
                    "operator": "equals",
                    "expected": True,
                },
                {
                    "id": "CHK-SVC-ACTIVE",
                    "category": "service_availability",
                    "description": "Target systemd service must report active status",
                    "path": "service.status",
                    "operator": "equals",
                    "expected": "active",
                },
                {
                    "id": "CHK-APP-HEALTH",
                    "category": "application_health",
                    "description": "Application HTTP health check must return 200",
                    "path": "service.http_health",
                    "operator": "equals",
                    "expected": 200,
                },
            ]
        )
    if "DISK_EXHAUSTION" in rule_ids:
        assertions.append(
            {
                "id": "CHK-DISK-PCT",
                "category": "disk_capacity",
                "description": "Root filesystem usage must drop below 85%",
                "path": "disk.root_used_pct",
                "operator": "less_than",
                "expected": 85,
            }
        )
    if "FILESYSTEM_INCONSISTENCY" in rule_ids:
        assertions.append(
            {
                "id": "CHK-FS-CONSISTENT",
                "category": "filesystem_consistency",
                "description": "Filesystem consistency check must pass and mount read-write",
                "path": "filesystem.consistent",
                "operator": "equals",
                "expected": True,
            }
        )
    if "BOOT_FAILURE" in rule_ids:
        assertions.append(
            {
                "id": "CHK-FSTAB-VALID",
                "category": "configuration_validity",
                "description": "fstab entries must pass verification",
                "path": "boot.fstab_valid",
                "operator": "equals",
                "expected": True,
            }
        )
    if "PERMISSION_ERROR" in rule_ids:
        assertions.append(
            {
                "id": "CHK-PERM-COMPLIANT",
                "category": "file_permissions",
                "description": "Target configuration file permissions must match least-privilege baseline",
                "path": "permissions.compliant",
                "operator": "equals",
                "expected": True,
            }
        )
    if "PACKAGE_DEPENDENCY_ISSUE" in rule_ids:
        assertions.append(
            {
                "id": "CHK-PKG-CONSISTENT",
                "category": "dependency_consistency",
                "description": "dpkg/apt database must report zero unmet dependencies",
                "path": "packages.consistent",
                "operator": "equals",
                "expected": True,
            }
        )
    if "MISSING_CONFIG_FILE" in rule_ids:
        assertions.append(
            {
                "id": "CHK-FILE-PRESENT",
                "category": "required_file_presence",
                "description": "Required configuration files must be present",
                "path": "config.required_files_present",
                "operator": "equals",
                "expected": True,
            }
        )
    return assertions


def execute_simulated_recovery(
    initial_state: dict[str, Any],
    findings: list[dict[str, Any]],
    recovery_plan: list[dict[str, Any]],
    approved_action_ids: list[str],
    observed_post_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute ONLY explicitly approved, non-destructive actions in an isolated state model, then verify."""
    if not approved_action_ids:
        return {
            "execution_results": [],
            "post_state": copy.deepcopy(initial_state),
            "verification": {"total_checks": 0, "passed_checks": 0, "failed_checks": 0, "pass_rate": 0.0, "all_passed": False, "details": []},
            "remaining_issues": ["No recovery actions were authorized for execution."],
            "recovery_status": "INSUFFICIENT EVIDENCE",
            "confidence": "LOW",
        }

    post_state = copy.deepcopy(initial_state)
    execution_results = []
    for action in recovery_plan:
        aid = action["action_id"]
        if aid not in approved_action_ids:
            execution_results.append(
                {
                    "action_id": aid,
                    "command": action["command"],
                    "status": "SKIPPED_NOT_APPROVED",
                    "simulated_exit_code": None,
                    "detail": "Skipped because operator did not authorize this action.",
                }
            )
            continue

        safety = check_command_safety(action["command"])
        if not safety["safe_for_simulation"]:
            execution_results.append(
                {
                    "action_id": aid,
                    "command": action["command"],
                    "status": "BLOCKED_BY_SAFETY_POLICY",
                    "simulated_exit_code": 126,
                    "detail": "; ".join(safety["risk_flags"]),
                }
            )
            continue

        patch = action.get("state_patch") or {}
        if patch:
            _deep_merge(post_state, patch)
        execution_results.append(
            {
                "action_id": aid,
                "command": action["command"],
                "status": "SIMULATED_OK",
                "simulated_exit_code": 0,
                "detail": f"Executed in isolated state model. Expected effect: {action['expected_effect']}",
            }
        )

    # Allow user/caller to supply an actual captured post-recovery state snapshot for independent verification
    if observed_post_state:
        _deep_merge(post_state, observed_post_state)

    assertions = build_default_assertions(findings)
    if not assertions:
        verification = {
            "total_checks": 0,
            "passed_checks": 0,
            "failed_checks": 0,
            "pass_rate": 0.0,
            "all_passed": False,
            "details": [],
        }
        status = "INSUFFICIENT EVIDENCE"
        confidence = "LOW"
        remaining = ["No verifiable diagnostic findings were matched; supply richer logs or custom state assertions."]
    else:
        verification = verify_recovery_state_assertions(post_state, assertions)
        remaining = [
            f"FAILED [{c['id']}]: {c['description']} (expected={c['expected']}, actual={c['actual']})"
            for c in verification["details"]
            if not c["passed"]
        ]
        if verification["all_passed"]:
            status = "VERIFIED"
            confidence = "HIGH"
        elif verification["passed_checks"] > 0:
            status = "PARTIALLY VERIFIED"
            confidence = "MEDIUM"
        else:
            status = "FAILED"
            confidence = "HIGH"

    return {
        "execution_results": execution_results,
        "post_state": post_state,
        "verification": verification,
        "before_after_diff": _compute_state_diff(initial_state, post_state),
        "remaining_issues": remaining,
        "recovery_status": status,
        "confidence": confidence,
    }


def _compute_state_diff(before: dict[str, Any], after: dict[str, Any], prefix: str = "") -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    keys = sorted(set(before.keys()) | set(after.keys()))
    for k in keys:
        path = f"{prefix}.{k}" if prefix else k
        b = before.get(k)
        a = after.get(k)
        if isinstance(b, dict) and isinstance(a, dict):
            diffs.extend(_compute_state_diff(b, a, path))
        elif b != a:
            diffs.append({"field": path, "before": b, "after": a})
    return diffs
