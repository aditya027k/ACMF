"""Safe database migration and college administration CLI for ACMF."""

from __future__ import annotations

import argparse
import sys

from auth_service import AuthService
from database import Database
from security import evaluate_production_gates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ACMF MySQL migration and college access management CLI."
    )
    parser.add_argument("--status", action="store_true", help="Show applied migrations.")
    parser.add_argument(
        "--startup",
        action="store_true",
        help="Non-fatal startup check/migration hook for cloud deployment.",
    )
    parser.add_argument(
        "--check-prod",
        action="store_true",
        help="Validate production readiness and security gates without printing secrets.",
    )
    parser.add_argument(
        "--rollback-auth",
        action="store_true",
        help="Roll back auth extension tables only (preserves users, chats, memories).",
    )
    parser.add_argument(
        "--create-invite",
        action="store_true",
        help="Generate a college invitation code.",
    )
    parser.add_argument("--email", default="", help="Optional restricted email for invite.")
    parser.add_argument("--role", default="student", choices=["student", "admin"])
    parser.add_argument("--max-uses", type=int, default=1)
    parser.add_argument("--expires-days", type=int, default=7)
    parser.add_argument("--approve-user-id", type=int, help="Approve a pending user by ID.")
    parser.add_argument("--promote-admin-id", type=int, help="Promote a user to admin by ID.")
    parser.add_argument(
        "--issue-reset-token",
        default="",
        help="Issue a single-use 30-min local password reset token for a registered email.",
    )
    parser.add_argument("--list-legacy", action="store_true", help="List unowned legacy accounts.")
    parser.add_argument("--claim-legacy", type=int, help="Legacy user_id to transfer.")
    parser.add_argument("--to-user-id", type=int, help="Verified target user_id.")
    parser.add_argument("--confirm", action="store_true", help="Confirm rollback or legacy transfer.")

    args = parser.parse_args(argv)

    if args.check_prod:
        gates = evaluate_production_gates()
        failed_critical = False
        for gate in gates:
            status = "PASS" if gate["ok"] else ("FAIL" if gate["critical"] else "WARN")
            print(f"[{status}] {gate['name']}: {gate['message']}")
            if not gate["ok"] and gate["critical"]:
                failed_critical = True
        return 1 if failed_critical else 0

    db = Database.from_environment()

    if args.rollback_auth:
        if not args.confirm:
            print("Refusing rollback without --confirm.", file=sys.stderr)
            return 2
        if hasattr(db, "rollback_auth_migration"):
            db.rollback_auth_migration(confirm=True)
            print("Auth extension tables rolled back safely; existing users, chats, and memories preserved.")
        else:
            print("Rollback is only applicable to MySQL migrations.", file=sys.stderr)
            return 2
        return 0

    try:
        db.wait_until_ready()
        db.initialize()
        db.prune_expired_security_records()
    except Exception as exc:
        if args.startup:
            print(f"Startup DB check deferred to UI: {exc}")
            return 0
        raise

    if args.startup:
        print("Startup DB initialization complete.")
        return 0

    if args.status:
        rows = db.get_migration_status()
        for row in rows:
            print(f"{row['version']}  applied_at={row['applied_at']}")
        return 0

    if args.create_invite:
        service = AuthService(db)
        code = service.create_college_invite(
            admin_user_id=None,
            allowed_email=args.email or None,
            assigned_role=args.role,
            max_uses=args.max_uses,
            expires_days=args.expires_days,
        )
        print(f"College invite code (save now, shown once): {code}")
        return 0

    if args.approve_user_id:
        ok = db.update_user_access(args.approve_user_id, approval_status="approved")
        print("User approved." if ok else "User not found or legacy account.")
        return 0 if ok else 1

    if args.promote_admin_id:
        ok = db.update_user_access(args.promote_admin_id, approval_status="approved", role="admin")
        print("User promoted to admin." if ok else "User not found or legacy account.")
        return 0 if ok else 1

    if args.issue_reset_token:
        service = AuthService(db)
        token = service.issue_admin_local_reset_token(None, args.issue_reset_token)
        print(f"Single-use local reset token (valid 30 min): {token}")
        return 0

    if args.list_legacy:
        rows = db.list_legacy_users()
        if not rows:
            print("No unowned legacy accounts found.")
        for row in rows:
            print(
                f"user_id={row['user_id']} username={row['username']} "
                f"sessions={row['session_count']} memories={row['memory_count']}"
            )
        return 0

    if args.claim_legacy is not None:
        if args.to_user_id is None or not args.confirm:
            print("Provide --to-user-id and --confirm to transfer legacy data.", file=sys.stderr)
            return 2
        moved = db.claim_legacy_user_data(args.claim_legacy, args.to_user_id)
        print(
            f"Transferred {moved['sessions']} sessions and {moved['memories']} memories "
            f"from legacy user_id={args.claim_legacy} to user_id={args.to_user_id}."
        )
        return 0

    print("Database schema and non-destructive migrations are up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
