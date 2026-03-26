# 🖥️ AD User Manager — Active Directory User Management Tool

A Python-based Active Directory user management simulator for IT support professionals. Handles the full employee lifecycle — onboarding, offboarding, password resets, group management, account unlocks, and audit reporting — mirroring real enterprise AD workflows.

![Onboarding Demo](screenshots/onboard-demo.png)

---

## 🔍 Overview

AD User Manager replicates the daily tasks an IT support technician performs in Active Directory. It uses a local JSON datastore to simulate AD operations, making it portable and demo-friendly without requiring a domain controller.

Every action follows the same procedures used in production environments:

- **Onboarding** creates a user in the correct Organizational Unit (OU), assigns department-based security groups, generates a temporary password that must be changed at first login, and logs everything.
- **Offboarding** disables the account, randomizes the password, strips group memberships, moves the account to a Disabled Users OU, and creates a checklist of remaining tasks (email forwarding, drive archival).
- **Password resets** validate against a configurable password policy (length, complexity, expiry) and support both admin-set and auto-generated temporary passwords.
- **Audit reports** flag accounts needing attention: expiring passwords, locked accounts, users who have never logged in, and department breakdowns.

---

## ✨ Features

- **User Onboarding** — auto-generates usernames (first initial + last name), places users in department OUs, assigns security groups
- **User Offboarding** — secure deprovisioning with password reset, group removal, OU move, and audit trail
- **Password Management** — reset with auto-generated or custom passwords, policy enforcement, expiry tracking
- **Account Unlock** — clear lockouts from failed login attempts
- **Group Management** — add/remove users from security groups
- **User Lookup** — detailed account view with all properties
- **Bulk Onboarding** — import multiple new hires from a CSV file
- **Audit Reports** — comprehensive directory health check with CSV export
- **Full Audit Log** — every action is timestamped and logged
- **Interactive Mode** — menu-driven interface for hands-on use
- **CLI Mode** — command-line flags for scripting and automation
- **No Dependencies** — runs on Python 3.8+ standard library only

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8+
- No external packages required

### Installation

```bash
git clone https://github.com/stephen0099git/ad-user-manager.git
cd ad-user-manager
```

### Usage

#### Interactive Mode

```bash
python ad_manager.py
```

This launches a menu where you can onboard users, reset passwords, run audits, and more.

#### CLI Mode (for scripting)

```bash
# Onboard a new employee
python ad_manager.py onboard --first Jane --last Smith --dept IT --title "Help Desk Analyst"

# Offboard a departing employee
python ad_manager.py offboard --user jsmith --reason "Resignation"

# Reset a user's password (auto-generated)
python ad_manager.py reset-password --user jsmith

# Reset with a specific password
python ad_manager.py reset-password --user jsmith --password "SecureP@ss123!"

# Unlock a locked account
python ad_manager.py unlock --user jsmith

# Look up a user's details
python ad_manager.py lookup --user jsmith

# List all active users
python ad_manager.py list --status active

# List users in a specific department
python ad_manager.py list --dept Engineering

# Generate an audit report
python ad_manager.py audit

# Bulk onboard from CSV
python ad_manager.py bulk-onboard --file data/sample_new_hires.csv
```

---

## 📁 Project Structure

```
ad-user-manager/
├── ad_manager.py              # Main script — all AD operations
├── data/
│   ├── users.json             # User database (auto-generated, gitignored)
│   └── sample_new_hires.csv   # Sample CSV for bulk onboarding demo
├── logs/
│   └── audit.log              # Timestamped audit trail (gitignored)
├── reports/                   # Generated audit reports (gitignored)
├── screenshots/               # Screenshots for README
├── .gitignore
├── LICENSE
└── README.md
```

---

## 🏢 Simulated AD Structure

### Organizational Units (OUs)

| Department | OU Path | Auto-Assigned Groups |
|---|---|---|
| IT | `OU=IT,DC=company,DC=local` | Domain Users, IT-Staff, VPN-Users, Remote-Desktop-Users |
| HR | `OU=HR,DC=company,DC=local` | Domain Users, HR-Staff, Payroll-Readers |
| Sales | `OU=Sales,DC=company,DC=local` | Domain Users, Sales-Team, CRM-Users |
| Marketing | `OU=Marketing,DC=company,DC=local` | Domain Users, Marketing-Team, Social-Media-Access |
| Finance | `OU=Finance,DC=company,DC=local` | Domain Users, Finance-Staff, Accounting-System |
| Engineering | `OU=Engineering,DC=company,DC=local` | Domain Users, Dev-Team, GitHub-Access, VPN-Users |
| Operations | `OU=Operations,DC=company,DC=local` | Domain Users, Ops-Team, Building-Access |
| Executive | `OU=Executive,DC=company,DC=local` | Domain Users, Executive-Staff, All-Access, VPN-Users |

### Password Policy

| Setting | Value |
|---|---|
| Minimum Length | 12 characters |
| Uppercase Required | Yes |
| Lowercase Required | Yes |
| Digit Required | Yes |
| Special Character Required | Yes |
| Max Password Age | 90 days |
| Password History | 5 (cannot reuse last 5) |

---

## 💡 What This Demonstrates

| Skill Area | How It's Demonstrated |
|---|---|
| **Active Directory** | User/OU/group structure, naming conventions, account lifecycle |
| **Onboarding/Offboarding** | Full provisioning and secure deprovisioning procedures |
| **Access Control** | Role-based group assignments, principle of least privilege |
| **Password Policy** | Complexity requirements, expiry, forced reset on first login |
| **Audit & Compliance** | Comprehensive logging, CSV reports, flagging stale accounts |
| **Automation** | CLI interface for scripting, bulk operations via CSV import |
| **ITIL Practices** | Change management (logging), access management, incident response (unlock) |

---

## 🗺️ Roadmap

- [ ] LDAP integration for real AD environments
- [ ] Email notification to new hires with credentials
- [ ] Scheduled password expiry alerts
- [ ] Role-based access templates (beyond department defaults)
- [ ] PowerShell export for running commands against real AD
- [ ] Web dashboard for non-technical HR staff

---

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Stephen Smith**  
- GitHub: [@stephen0099git](https://github.com/stephen0099git)
