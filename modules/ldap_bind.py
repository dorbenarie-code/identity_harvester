from modules.interface import IAttackModule
from typing import List, Dict, Any
from impacket.ldap import ldap

class LDAPBindVerifier(IAttackModule):
    """
    Module to verify credentials against Active Directory using LDAP.
    Includes robust error handling to diagnose connection issues.
    """

    def get_name(self) -> str:
        return "LDAP Credentials Verification"

    def get_description(self) -> str:
        return "Attempts to bind (login) to the DC using provided credentials."

    def _convert_domain_to_dn(self, domain: str) -> str:
        """Helper to convert domain to Distinguished Name"""
        parts = domain.split('.')
        dn = ",".join([f"DC={part}" for part in parts])
        return dn

    def run(self, target_ip: str, domain: str, username: str = None, password: str = None) -> List[Dict[str, Any]]:
        findings = []
        
        if not username or not password:
            return []

        try:
            # Construct LDAP URL
            target_url = f"ldap://{target_ip}"
            base_dn = self._convert_domain_to_dn(domain)
            
            # Create connection
            connection = ldap.LDAPConnection(target_url, baseDN=base_dn)
            
            # Attempt Login
            # Passing domain is crucial for NTLM auth
            connection.login(username, password)

            # If we reached here -> SUCCESS
            findings.append({
                "type": "credentials_check",
                "status": "VALID",
                "description": f"Successfully authenticated as {username}",
                "details": "LDAP Bind successful"
            })
                
        except ldap.LDAPSessionError as e:
            # Handle specific LDAP authentication errors
            if 'invalidCredentials' in str(e):
                 findings.append({
                    "type": "credentials_check",
                    "status": "INVALID",
                    "description": f"Authentication failed for {username}",
                    "details": "Invalid Credentials"
                })
            else:
                # Handle other LDAP errors (e.g., account locked, strong auth required)
                 findings.append({
                    "type": "credentials_check",
                    "status": "ERROR",
                    "description": f"LDAP Logic Error: {str(e)}",
                    "details": str(e)
                })

        except Exception as e:
            # Handle ANY other error (Network, Syntax, Python bugs)
            # This captures the "Silent Failures"
            findings.append({
                "type": "error",
                "status": "CRITICAL",
                "description": f"System/Network Error: {str(e)}",
                "details": str(type(e))
            })

        return findings
