# Identity Harvester 🛡️💀  
### Active Directory Attack Automation Framework

> **Status:** Completed (end-to-end attack chain)  
> **Environment:** Linux (attacker) vs. Windows Server 2022 Domain Controller (target)  
> **Language / Stack:** Python 3, Impacket, PyASN1

---

## 📌 About the Project

**Identity Harvester** is a modular attack framework built to automate identity-based attacks in an Active Directory environment.

The project simulates a realistic **Red Team** scenario:

- The attacker has an initial foothold on a **Linux** machine inside the corporate network.
- The target is a **Windows Server 2022** Domain Controller.
- The goal is to perform **lateral movement** and extract password hashes for high-value users and infrastructure services.

The system was designed with a strong focus on **SOLID principles** and a **modular OOP architecture**, making the codebase easier to maintain, extend, and reason about.

---

## 🚀 Capabilities

The framework currently automates two core attack techniques, end-to-end:

### 1. AS-REP Roasting (Initial Compromise)

Targets user accounts configured without Kerberos pre-authentication.

- **Recon:**  
  Identifies users with the `UF_DONT_REQUIRE_PREAUTH` flag set.
- **Attack:**  
  Crafts a raw `AS_REQ` packet manually (ASN.1) to control the encryption behavior instead of relying on helper functions.
- **Result:**  
  Extracts Kerberos AS-REP hashes into `hashes.txt` for offline cracking.

---

### 2. Kerberoasting (Lateral Movement)

Targets service accounts to support privilege escalation.

- **Recon:**  
  Enumerates users with a `servicePrincipalName` set, while filtering out computer accounts.
- **Attack:**  
  Requests service tickets (`TGS`) from the Domain Controller for the discovered SPNs.
- **Result:**  
  Extracts Kerberos TGS hashes into `hashes_tgs.txt` for offline cracking.

### 3. Privilege Escalation Recon (Domain Admin Hunter)

Targets high-value accounts to prepare for total domain compromise.

- **Discovery Strategy:** Uses a dynamic LDAP approach to resolve the 'Domain Admins' group DN automatically, rather than guessing hardcoded paths.
- **Robustness:** Implements recursive logic (`memberOf` chain) to find nested admins, while handling various object types (`SearchResultEntry`) and encoding issues (Bytes vs. String) gracefully.
- **Result:** Identifies potential targets for lateral movement (e.g., finding where an admin is logged in).

---

### 4. Domain Dominance (DCSync Attack) 👑

The "End Game" module. Simulates the behavior of a Domain Controller to extract sensitive data.

- **Technique:** Leverages the **MS-DRSR** (Directory Replication Service Remote) protocol via RPC.
- **Attack Flow:** Once Admin credentials are secured (Phase 1), this module impersonates a DC and requests the replication of the **krbtgt** account hash.
- **Impact:** Extracting the `krbtgt` NTLM hash allows the attacker to forge a **Golden Ticket**, granting unlimited, persistent access to the entire domain (Persistence).

---

## ⚙️ Execution Flow (Attack Chain)

The tool operates in two distinct logical phases, orchestrated by `main.py`:

1.  **Phase 1 (Standard User Context):** Performs network validation (SMB), credentials check (LDAP), and vulnerability scanning (AS-REP/Kerberoasting). It identifies the "Path to Power".
    
2.  **Phase 2 (Elevated Context):** Simulates the post-exploitation phase. Using compromised high-privilege credentials, it executes the DCSync attack to achieve Domain Dominance.


---

## 🛠️ Architecture & Technical Notes

The project follows a strict OOP structure:

- `modules/interface.py` defines a common **interface/contract** for all modules.
- Each module (scanner, attack, recon, etc.) implements this interface and focuses on a single responsibility.

### Protocol-Level Challenges (Technical Deep Dive)

During development, the project had to work around both **Windows Server 2022 security behaviors** and some **library-level limitations** in Python tooling.

Key technical aspects:

- **Raw Packet Crafting (Kerberos AS-REP):**  
  The AS-REP module does **not** rely solely on high-level Impacket helpers.  
  Instead, it manually builds the Kerberos request at the **byte / ASN.1** level to **force RC4-based encryption** (easier to crack) instead of AES, which is increasingly common in modern domains.

- **Manual ASN.1 Decoding (Kerberoasting):**  
  The Kerberoasting module uses a **manual decoder** to extract the encrypted cipher data from raw binary structures returned by the Domain Controller.  
  This gives fine-grained control over how the TGS responses are parsed and how the final hash format is produced for cracking tools.

Overall, the architecture keeps the **orchestration** logic separate from the **attack/recon** primitives, making it easier to plug in additional modules later.

---

## 💻 Installation & Usage

### Prerequisites

- Linux attacker machine with network access to the Domain Controller
- Python **3.x**
- [Impacket](https://github.com/fortra/impacket)
- [Hashcat](https://hashcat.net/hashcat/) (for the cracking phase)
- Recommended: a Python virtual environment

### Setup

```bash
git clone <YOUR_REPO_URL> identity_harvester
cd identity_harvester

# (Optional) create and activate a virtualenv
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
If there is no requirements.txt in your setup, install at minimum:
impacket, pyasn1, and any other libraries used in the code.

Running the Tool
Open main.py and configure the connection parameters
(e.g., Domain Controller IP address and other relevant settings for your lab).

Run:

bash
Copy code
python3 main.py
The orchestrator will:

Validate network access (SMB / LDAP reachability).

Authenticate to the domain.

Run the AS-REP roasting and Kerberoasting modules.

Save the resulting hashes to disk for offline cracking.

🔐 Hash Cracking Workflow
After a successful run, the tool generates two hash files:

hashes.txt – AS-REP roasting output (for vulnerable pre-auth-disabled users).

hashes_tgs.txt – Kerberoasting output (for service accounts).

You can crack them with Hashcat using the following modes:

AS-REP Roasting (Mode 18200)
bash
Copy code
hashcat -m 18200 hashes.txt wordlist.txt --force
Kerberoasting (Mode 13100)
bash
Copy code
hashcat -m 13100 hashes_tgs.txt wordlist.txt --force
Replace wordlist.txt with your preferred wordlist.

📁 Project Structure
plaintext
Copy code                 
identity_harvester/
├── main.py                     # Orchestrator (entry point - Multi-phase execution)
├── .gitignore                  # Security & OpSec configuration
├── modules/
│   ├── interface.py            # Abstract base class / module contract
│   ├── smb_check.py            # Network reachability checks (SMB)
│   ├── ldap_bind.py            # LDAP authentication & credentials validation
│   ├── asrep_scanner.py        # Recon Module A: AS-REP vulnerable users scanner
│   ├── asrep_attack.py         # Attack Module A: AS-REP Roasting (Force RC4)
│   ├── kerberoast_scanner.py   # Recon Module B: SPN / Service Account enumeration
│   ├── kerberoast_attack.py    # Attack Module B: Kerberoasting (TGS extraction)
│   ├── admin_scanner.py        # Recon Module C: Domain Admin Hunter (Recursive & Dynamic)
│   └── dcsync_attack.py        # Attack Module C: DCSync (SecretsDump / Golden Ticket)
└── README.md                   # Documentation

⚠️ Disclaimer
This tool was developed for educational purposes and for building a cybersecurity portfolio.

Use it only in lab environments or on systems you own or have explicit written permission to test.

The author is not responsible for any misuse or damage caused by running this code in unauthorized environments.
