#!/usr/bin/env python3
"""
AD User Manager
===============
A simulated Active Directory user management tool for IT support.
Handles onboarding, offboarding, password resets, group management,
and audit reporting — mirroring real enterprise AD workflows.

Author: Stephen Smith
License: MIT
"""

import json
import os
import sys
import datetime
import argparse
import random
import string
import hashlib
import csv


# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
LOG_FILE = os.path.join(LOG_DIR, "audit.log")

# Organizational Units (simulated AD OUs)
DEPARTMENTS = {
    "IT": {"ou": "OU=IT,DC=company,DC=local", "groups": ["Domain Users", "IT-Staff", "VPN-Users", "Remote-Desktop-Users"]},
    "HR": {"ou": "OU=HR,DC=company,DC=local", "groups": ["Domain Users", "HR-Staff", "Payroll-Readers"]},
    "Sales": {"ou": "OU=Sales,DC=company,DC=local", "groups": ["Domain Users", "Sales-Team", "CRM-Users"]},
    "Marketing": {"ou": "OU=Marketing,DC=company,DC=local", "groups": ["Domain Users", "Marketing-Team", "Social-Media-Access"]},
    "Finance": {"ou": "OU=Finance,DC=company,DC=local", "groups": ["Domain Users", "Finance-Staff", "Accounting-System"]},
    "Engineering": {"ou": "OU=Engineering,DC=company,DC=local", "groups": ["Domain Users", "Dev-Team", "GitHub-Access", "VPN-Users"]},
    "Operations": {"ou": "OU=Operations,DC=company,DC=local", "groups": ["Domain Users", "Ops-Team", "Building-Access"]},
    "Executive": {"ou": "OU=Executive,DC=company,DC=local", "groups": ["Domain Users", "Executive-Staff", "All-Access", "VPN-Users"]},
}

PASSWORD_POLICY = {
    "min_length": 12,
    "require_uppercase": True,
    "require_lowercase": True,
    "require_digit": True,
    "require_special": True,
    "max_age_days": 90,
    "history_count": 5,
}


# ──────────────────────────────────────────────
# Data Layer
# ──────────────────────────────────────────────

def ensure_dirs():
    """Create data directories if they don't exist."""
    for d in [DATA_DIR, LOG_DIR, REPORT_DIR]:
        os.makedirs(d, exist_ok=True)


def load_users():
    """Load user database from JSON file."""
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, "r") as f:
            return json.load(f)
    return {}


def save_users(users):
    """Save user database to JSON file."""
    ensure_dirs()
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2, default=str)


def audit_log(action, username, details="", performed_by="admin"):
    """Write an entry to the audit log."""
    ensure_dirs()
    timestamp = datetime.datetime.now().isoformat()
    entry = f"[{timestamp}] {action} | User: {username} | By: {performed_by} | {details}\n"
    with open(LOG_FILE, "a") as f:
        f.write(entry)
    return entry.strip()


# ──────────────────────────────────────────────
# Username & Password Generation
# ──────────────────────────────────────────────

def generate_username(first_name, last_name, existing_users):
    """
    Generate a unique username following enterprise conventions.
    Format: first initial + last name (e.g., jsmith)
    Appends number if duplicate exists.
    """
    base = (first_name[0] + last_name).lower().replace(" ", "").replace("-", "")
    # Keep only alphanumeric
    base = "".join(c for c in base if c.isalnum())

    username = base
    counter = 1
    while username in existing_users:
        username = f"{base}{counter}"
        counter += 1
    return username


def generate_temp_password():
    """Generate a temporary password that meets the password policy."""
    uppercase = random.choices(string.ascii_uppercase, k=3)
    lowercase = random.choices(string.ascii_lowercase, k=4)
    digits = random.choices(string.digits, k=3)
    special = random.choices("!@#$%&*", k=2)

    password = uppercase + lowercase + digits + special
    random.shuffle(password)
    return "".join(password)


def hash_password(password):
    """Hash a password (simulated — real AD uses Kerberos/NTLM)."""
    return hashlib.sha256(password.encode()).hexdigest()


def check_password_policy(password):
    """Validate password against the policy."""
    issues = []
    if len(password) < PASSWORD_POLICY["min_length"]:
        issues.append(f"Must be at least {PASSWORD_POLICY['min_length']} characters")
    if PASSWORD_POLICY["require_uppercase"] and not any(c.isupper() for c in password):
        issues.append("Must contain at least one uppercase letter")
    if PASSWORD_POLICY["require_lowercase"] and not any(c.islower() for c in password):
        issues.append("Must contain at least one lowercase letter")
    if PASSWORD_POLICY["require_digit"] and not any(c.isdigit() for c in password):
        issues.append("Must contain at least one digit")
    if PASSWORD_POLICY["require_special"] and not any(c in "!@#$%^&*()_+-=[]{}|;:',.<>?" for c in password):
        issues.append("Must contain at least one special character")
    return issues


# ──────────────────────────────────────────────
# Core Operations
# ──────────────────────────────────────────────

def onboard_user(first_name, last_name, department, title="", manager="", email_override=None):
    """
    Onboard a new employee — full AD account provisioning.
    
    Steps (mirrors real-world IT onboarding):
    1. Generate unique username
    2. Create AD account in correct OU
    3. Set temporary password (must change at first login)
    4. Add to department security groups
    5. Create email address
    6. Log the action
    """
    users = load_users()

    if department not in DEPARTMENTS:
        print(f"  ❌ Error: Unknown department '{department}'.")
        print(f"     Valid departments: {', '.join(DEPARTMENTS.keys())}")
        return None

    dept_config = DEPARTMENTS[department]
    username = generate_username(first_name, last_name, users)
    temp_password = generate_temp_password()
    email = email_override or f"{username}@company.local"

    user = {
        "username": username,
        "first_name": first_name,
        "last_name": last_name,
        "display_name": f"{first_name} {last_name}",
        "email": email,
        "department": department,
        "title": title,
        "manager": manager,
        "ou": dept_config["ou"],
        "groups": dept_config["groups"].copy(),
        "status": "active",
        "password_hash": hash_password(temp_password),
        "must_change_password": True,
        "password_last_set": datetime.datetime.now().isoformat(),
        "password_expiry": (datetime.datetime.now() + datetime.timedelta(days=PASSWORD_POLICY["max_age_days"])).isoformat(),
        "account_created": datetime.datetime.now().isoformat(),
        "last_login": None,
        "login_count": 0,
        "locked": False,
        "failed_logins": 0,
        "account_disabled": False,
        "notes": [],
    }

    users[username] = user
    save_users(users)

    log_msg = audit_log(
        "USER_ONBOARDED",
        username,
        f"Name: {first_name} {last_name} | Dept: {department} | OU: {dept_config['ou']} | Groups: {', '.join(dept_config['groups'])}",
    )

    print("\n  ✅ USER ONBOARDED SUCCESSFULLY")
    print("  " + "─" * 45)
    print(f"  Display Name:     {first_name} {last_name}")
    print(f"  Username:         {username}")
    print(f"  Email:            {email}")
    print(f"  Department:       {department}")
    print(f"  Title:            {title or 'N/A'}")
    print(f"  Manager:          {manager or 'N/A'}")
    print(f"  OU:               {dept_config['ou']}")
    print(f"  Security Groups:  {', '.join(dept_config['groups'])}")
    print(f"  Temp Password:    {temp_password}")
    print(f"  Password Expiry:  {user['password_expiry'][:10]}")
    print("  " + "─" * 45)
    print(f"  ⚠️  User must change password at first login.")
    print(f"  📝 {log_msg}\n")

    return user


def offboard_user(username, reason="Employee departure"):
    """
    Offboard an employee — secure account deprovisioning.
    
    Steps (mirrors real-world IT offboarding):
    1. Disable the account
    2. Reset password to random (prevent access)
    3. Remove from all security groups (except Domain Users)
    4. Move to Disabled Users OU
    5. Set out-of-office / forward email (noted)
    6. Log the action
    """
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    user = users[username]
    if user["status"] == "disabled":
        print(f"  ⚠️  User '{username}' is already disabled.")
        return None

    # Disable account
    user["status"] = "disabled"
    user["account_disabled"] = True

    # Reset password to prevent access
    user["password_hash"] = hash_password(generate_temp_password())

    # Record removed groups before clearing
    removed_groups = [g for g in user["groups"] if g != "Domain Users"]
    user["groups"] = ["Domain Users"]

    # Move to Disabled OU
    old_ou = user["ou"]
    user["ou"] = "OU=Disabled-Users,DC=company,DC=local"

    # Add note
    user["notes"].append({
        "date": datetime.datetime.now().isoformat(),
        "action": "OFFBOARDED",
        "detail": reason,
    })
    user["offboarded_date"] = datetime.datetime.now().isoformat()

    users[username] = user
    save_users(users)

    log_msg = audit_log(
        "USER_OFFBOARDED",
        username,
        f"Reason: {reason} | Removed groups: {', '.join(removed_groups)} | Moved from {old_ou} to {user['ou']}",
    )

    print("\n  🔒 USER OFFBOARDED SUCCESSFULLY")
    print("  " + "─" * 45)
    print(f"  Username:         {username}")
    print(f"  Display Name:     {user['display_name']}")
    print(f"  Reason:           {reason}")
    print(f"  Account Status:   DISABLED")
    print(f"  Password:         RESET (randomized)")
    print(f"  Groups Removed:   {', '.join(removed_groups) or 'None'}")
    print(f"  Moved to OU:      {user['ou']}")
    print("  " + "─" * 45)
    print(f"  📧 TODO: Configure email forwarding / auto-reply")
    print(f"  💾 TODO: Archive user's home drive and mailbox")
    print(f"  📝 {log_msg}\n")

    return user


def reset_password(username, new_password=None):
    """
    Reset a user's password.
    
    If no password provided, generates a temporary one.
    Validates against password policy.
    """
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    user = users[username]

    if user["account_disabled"]:
        print(f"  ❌ Error: Cannot reset password — account is disabled.")
        return None

    if new_password:
        issues = check_password_policy(new_password)
        if issues:
            print(f"  ❌ Password does not meet policy requirements:")
            for issue in issues:
                print(f"     • {issue}")
            return None
        temp = False
    else:
        new_password = generate_temp_password()
        temp = True

    user["password_hash"] = hash_password(new_password)
    user["must_change_password"] = temp
    user["password_last_set"] = datetime.datetime.now().isoformat()
    user["password_expiry"] = (datetime.datetime.now() + datetime.timedelta(days=PASSWORD_POLICY["max_age_days"])).isoformat()
    user["locked"] = False
    user["failed_logins"] = 0

    users[username] = user
    save_users(users)

    log_msg = audit_log(
        "PASSWORD_RESET",
        username,
        f"Temp: {temp} | Must change at login: {temp} | Expiry: {user['password_expiry'][:10]}",
    )

    print(f"\n  🔑 PASSWORD RESET SUCCESSFUL")
    print("  " + "─" * 45)
    print(f"  Username:         {username}")
    if temp:
        print(f"  Temp Password:    {new_password}")
        print(f"  ⚠️  User must change password at next login.")
    else:
        print(f"  Password:         (set by administrator)")
    print(f"  Expiry:           {user['password_expiry'][:10]}")
    if user.get("locked"):
        print(f"  Account Unlocked: Yes")
    print("  " + "─" * 45)
    print(f"  📝 {log_msg}\n")

    return user


def unlock_account(username):
    """Unlock a locked account after failed login attempts."""
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    user = users[username]
    if not user["locked"]:
        print(f"  ℹ️  User '{username}' is not currently locked.")
        return user

    user["locked"] = False
    user["failed_logins"] = 0
    users[username] = user
    save_users(users)

    log_msg = audit_log("ACCOUNT_UNLOCKED", username, "Account unlocked by administrator")

    print(f"\n  🔓 ACCOUNT UNLOCKED")
    print(f"  Username: {username}")
    print(f"  📝 {log_msg}\n")
    return user


def add_to_group(username, group_name):
    """Add a user to a security group."""
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    user = users[username]
    if group_name in user["groups"]:
        print(f"  ℹ️  User '{username}' is already in group '{group_name}'.")
        return user

    user["groups"].append(group_name)
    users[username] = user
    save_users(users)

    log_msg = audit_log("GROUP_ADDED", username, f"Added to group: {group_name}")
    print(f"  ✅ Added '{username}' to group '{group_name}'")
    print(f"  📝 {log_msg}\n")
    return user


def remove_from_group(username, group_name):
    """Remove a user from a security group."""
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    user = users[username]
    if group_name not in user["groups"]:
        print(f"  ℹ️  User '{username}' is not in group '{group_name}'.")
        return user

    if group_name == "Domain Users":
        print(f"  ❌ Cannot remove user from 'Domain Users' (primary group).")
        return None

    user["groups"].remove(group_name)
    users[username] = user
    save_users(users)

    log_msg = audit_log("GROUP_REMOVED", username, f"Removed from group: {group_name}")
    print(f"  ✅ Removed '{username}' from group '{group_name}'")
    print(f"  📝 {log_msg}\n")
    return user


def lookup_user(username):
    """Display detailed information about a user."""
    users = load_users()

    if username not in users:
        print(f"  ❌ Error: User '{username}' not found.")
        return None

    u = users[username]
    status_icon = "✅" if u["status"] == "active" else "🔒"

    print(f"\n  {'═' * 50}")
    print(f"  USER DETAILS — {u['display_name']}")
    print(f"  {'═' * 50}")
    print(f"  Username:         {u['username']}")
    print(f"  Email:            {u['email']}")
    print(f"  Department:       {u['department']}")
    print(f"  Title:            {u.get('title', 'N/A') or 'N/A'}")
    print(f"  Manager:          {u.get('manager', 'N/A') or 'N/A'}")
    print(f"  Status:           {status_icon} {u['status'].upper()}")
    print(f"  OU:               {u['ou']}")
    print(f"  Security Groups:  {', '.join(u['groups'])}")
    print(f"  Account Created:  {u['account_created'][:10]}")
    print(f"  Last Login:       {u.get('last_login', 'Never') or 'Never'}")
    print(f"  Login Count:      {u.get('login_count', 0)}")
    print(f"  Locked:           {'🔴 YES' if u['locked'] else 'No'}")
    print(f"  Failed Logins:    {u.get('failed_logins', 0)}")
    print(f"  Password Expiry:  {u.get('password_expiry', 'N/A')[:10] if u.get('password_expiry') else 'N/A'}")
    print(f"  Must Change PW:   {'Yes' if u.get('must_change_password') else 'No'}")
    if u.get("notes"):
        print(f"\n  Notes:")
        for note in u["notes"]:
            print(f"    [{note['date'][:10]}] {note['action']}: {note['detail']}")
    print(f"  {'═' * 50}\n")
    return u


def list_users(status_filter=None, department_filter=None):
    """List all users with optional filtering."""
    users = load_users()

    if not users:
        print("  ℹ️  No users in the directory.")
        return

    filtered = users.values()
    if status_filter:
        filtered = [u for u in filtered if u["status"] == status_filter]
    if department_filter:
        filtered = [u for u in filtered if u["department"] == department_filter]
    filtered = list(filtered)

    if not filtered:
        print(f"  ℹ️  No users match the filter.")
        return

    print(f"\n  {'USERNAME':<16} {'DISPLAY NAME':<24} {'DEPARTMENT':<14} {'STATUS':<10} {'GROUPS'}")
    print(f"  {'─' * 90}")
    for u in sorted(filtered, key=lambda x: x["username"]):
        status = "✅ Active" if u["status"] == "active" else "🔒 Disabled"
        groups = ", ".join(g for g in u["groups"] if g != "Domain Users")
        print(f"  {u['username']:<16} {u['display_name']:<24} {u['department']:<14} {status:<10} {groups}")
    print(f"\n  Total: {len(filtered)} user(s)\n")


# ──────────────────────────────────────────────
# Audit & Reporting
# ──────────────────────────────────────────────

def generate_audit_report():
    """Generate a comprehensive user audit report."""
    users = load_users()

    if not users:
        print("  ℹ️  No users to audit.")
        return

    now = datetime.datetime.now()
    active = [u for u in users.values() if u["status"] == "active"]
    disabled = [u for u in users.values() if u["status"] == "disabled"]
    locked = [u for u in users.values() if u.get("locked")]
    expiring_soon = []
    never_logged_in = []

    for u in active:
        if u.get("password_expiry"):
            expiry = datetime.datetime.fromisoformat(u["password_expiry"])
            if expiry - now <= datetime.timedelta(days=14):
                expiring_soon.append(u)
        if not u.get("last_login"):
            never_logged_in.append(u)

    # By department
    dept_counts = {}
    for u in active:
        dept = u["department"]
        dept_counts[dept] = dept_counts.get(dept, 0) + 1

    print("\n  " + "═" * 55)
    print("  ACTIVE DIRECTORY AUDIT REPORT")
    print(f"  Generated: {now.isoformat()[:19]}")
    print("  " + "═" * 55)

    print(f"\n  📊 SUMMARY")
    print(f"     Total Accounts:         {len(users)}")
    print(f"     Active:                 {len(active)}")
    print(f"     Disabled:               {len(disabled)}")
    print(f"     Locked:                 {len(locked)}")

    print(f"\n  ⚠️  ITEMS REQUIRING ATTENTION")
    print(f"     Passwords expiring <14d: {len(expiring_soon)}")
    if expiring_soon:
        for u in expiring_soon:
            print(f"       • {u['username']} ({u['display_name']}) — expires {u['password_expiry'][:10]}")

    print(f"     Never logged in:         {len(never_logged_in)}")
    if never_logged_in:
        for u in never_logged_in:
            print(f"       • {u['username']} ({u['display_name']}) — created {u['account_created'][:10]}")

    if locked:
        print(f"     Locked accounts:")
        for u in locked:
            print(f"       • {u['username']} ({u['display_name']}) — {u.get('failed_logins', 0)} failed attempts")

    print(f"\n  🏢 USERS BY DEPARTMENT")
    for dept, count in sorted(dept_counts.items()):
        bar = "█" * count + "░" * (20 - min(count, 20))
        print(f"     {dept:<14} [{bar}] {count}")

    print("\n  " + "═" * 55 + "\n")

    # Save CSV report
    csv_path = os.path.join(REPORT_DIR, f"audit_{now.strftime('%Y%m%d_%H%M%S')}.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Username", "Display Name", "Email", "Department", "Title", "Status", "Locked", "Groups", "Created", "Last Login", "Password Expiry"])
        for u in sorted(users.values(), key=lambda x: x["username"]):
            writer.writerow([
                u["username"], u["display_name"], u["email"], u["department"],
                u.get("title", ""), u["status"], u.get("locked", False),
                "; ".join(u["groups"]), u["account_created"][:10],
                (u.get("last_login") or "Never")[:10] if u.get("last_login") else "Never",
                u.get("password_expiry", "")[:10] if u.get("password_expiry") else "",
            ])
    print(f"  📄 CSV report saved: {csv_path}")

    audit_log("AUDIT_REPORT", "ALL", f"Report generated — {len(users)} total accounts")


def bulk_onboard(csv_path):
    """
    Bulk onboard users from a CSV file.
    CSV format: first_name,last_name,department,title,manager
    """
    if not os.path.exists(csv_path):
        print(f"  ❌ Error: File '{csv_path}' not found.")
        return

    count = 0
    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            first = row.get("first_name", "").strip()
            last = row.get("last_name", "").strip()
            dept = row.get("department", "").strip()
            title = row.get("title", "").strip()
            manager = row.get("manager", "").strip()

            if not first or not last or not dept:
                print(f"  ⚠️  Skipping row — missing required fields: {row}")
                continue

            result = onboard_user(first, last, dept, title, manager)
            if result:
                count += 1

    print(f"\n  ✅ Bulk onboarding complete: {count} user(s) created.\n")


# ──────────────────────────────────────────────
# Interactive Mode
# ──────────────────────────────────────────────

def interactive_menu():
    """Run the tool in interactive mode with a menu."""
    print("\n" + "=" * 50)
    print("  🖥️  AD User Manager — Interactive Mode")
    print("=" * 50)

    while True:
        print("\n  ┌─────────────────────────────────────┐")
        print("  │  1. Onboard New User                │")
        print("  │  2. Offboard User                   │")
        print("  │  3. Reset Password                  │")
        print("  │  4. Unlock Account                  │")
        print("  │  5. Lookup User                     │")
        print("  │  6. List All Users                  │")
        print("  │  7. Add User to Group               │")
        print("  │  8. Remove User from Group          │")
        print("  │  9. Generate Audit Report           │")
        print("  │  0. Exit                            │")
        print("  └─────────────────────────────────────┘")

        choice = input("\n  Select an option: ").strip()

        if choice == "1":
            print("\n  --- Onboard New User ---")
            first = input("  First name: ").strip()
            last = input("  Last name: ").strip()
            print(f"  Departments: {', '.join(DEPARTMENTS.keys())}")
            dept = input("  Department: ").strip()
            title = input("  Job title (optional): ").strip()
            manager = input("  Manager username (optional): ").strip()
            if first and last and dept:
                onboard_user(first, last, dept, title, manager)
            else:
                print("  ❌ First name, last name, and department are required.")

        elif choice == "2":
            username = input("\n  Username to offboard: ").strip()
            reason = input("  Reason (optional): ").strip() or "Employee departure"
            if username:
                offboard_user(username, reason)

        elif choice == "3":
            username = input("\n  Username: ").strip()
            custom = input("  Set custom password? (y/n): ").strip().lower()
            if custom == "y":
                pw = input("  New password: ").strip()
                reset_password(username, pw)
            else:
                reset_password(username)

        elif choice == "4":
            username = input("\n  Username to unlock: ").strip()
            if username:
                unlock_account(username)

        elif choice == "5":
            username = input("\n  Username to lookup: ").strip()
            if username:
                lookup_user(username)

        elif choice == "6":
            print(f"\n  Filter by status (active/disabled/blank for all): ", end="")
            sf = input().strip() or None
            print(f"  Filter by department (blank for all): ", end="")
            df = input().strip() or None
            list_users(sf, df)

        elif choice == "7":
            username = input("\n  Username: ").strip()
            group = input("  Group name: ").strip()
            if username and group:
                add_to_group(username, group)

        elif choice == "8":
            username = input("\n  Username: ").strip()
            group = input("  Group name: ").strip()
            if username and group:
                remove_from_group(username, group)

        elif choice == "9":
            generate_audit_report()

        elif choice == "0":
            print("\n  👋 Exiting AD User Manager.\n")
            break

        else:
            print("  ❌ Invalid option. Try again.")


# ──────────────────────────────────────────────
# CLI Entry Point
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="AD User Manager — Simulated Active Directory user management for IT support.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ad_manager.py                                          # Interactive mode
  python ad_manager.py onboard --first Jane --last Smith --dept IT --title "Help Desk Analyst"
  python ad_manager.py offboard --user jsmith --reason "Resignation"
  python ad_manager.py reset-password --user jsmith
  python ad_manager.py unlock --user jsmith
  python ad_manager.py lookup --user jsmith
  python ad_manager.py list --status active --dept Engineering
  python ad_manager.py audit
  python ad_manager.py bulk-onboard --file new_hires.csv
        """,
    )

    sub = parser.add_subparsers(dest="command")

    # Onboard
    p_on = sub.add_parser("onboard", help="Onboard a new user")
    p_on.add_argument("--first", required=True, help="First name")
    p_on.add_argument("--last", required=True, help="Last name")
    p_on.add_argument("--dept", required=True, help="Department")
    p_on.add_argument("--title", default="", help="Job title")
    p_on.add_argument("--manager", default="", help="Manager's username")

    # Offboard
    p_off = sub.add_parser("offboard", help="Offboard a user")
    p_off.add_argument("--user", required=True, help="Username")
    p_off.add_argument("--reason", default="Employee departure", help="Reason for offboarding")

    # Reset password
    p_pw = sub.add_parser("reset-password", help="Reset a user's password")
    p_pw.add_argument("--user", required=True, help="Username")
    p_pw.add_argument("--password", default=None, help="New password (omit for auto-generated)")

    # Unlock
    p_ul = sub.add_parser("unlock", help="Unlock a locked account")
    p_ul.add_argument("--user", required=True, help="Username")

    # Lookup
    p_lu = sub.add_parser("lookup", help="Look up user details")
    p_lu.add_argument("--user", required=True, help="Username")

    # List
    p_ls = sub.add_parser("list", help="List all users")
    p_ls.add_argument("--status", default=None, help="Filter by status (active/disabled)")
    p_ls.add_argument("--dept", default=None, help="Filter by department")

    # Audit
    sub.add_parser("audit", help="Generate audit report")

    # Bulk onboard
    p_bulk = sub.add_parser("bulk-onboard", help="Bulk onboard from CSV")
    p_bulk.add_argument("--file", required=True, help="Path to CSV file")

    args = parser.parse_args()

    ensure_dirs()

    if args.command is None:
        interactive_menu()
    elif args.command == "onboard":
        onboard_user(args.first, args.last, args.dept, args.title, args.manager)
    elif args.command == "offboard":
        offboard_user(args.user, args.reason)
    elif args.command == "reset-password":
        reset_password(args.user, args.password)
    elif args.command == "unlock":
        unlock_account(args.user)
    elif args.command == "lookup":
        lookup_user(args.user)
    elif args.command == "list":
        list_users(args.status, args.dept)
    elif args.command == "audit":
        generate_audit_report()
    elif args.command == "bulk-onboard":
        bulk_onboard(args.file)


if __name__ == "__main__":
    main()
