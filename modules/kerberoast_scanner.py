from modules.interface import IAttackModule
from typing import List, Dict, Any
from impacket.ldap import ldap

class KerberoastScanner(IAttackModule):
    """
    Module to scan for users vulnerable to Kerberoasting.
    Filters out Machine Accounts (ending with $) to focus on real users.
    """

    def get_name(self) -> str:
        return "Kerberoasting Vulnerability Scanner"

    def get_description(self) -> str:
        return "Queries LDAP to find Service Accounts (excluding computers)."

    def _convert_domain_to_dn(self, domain: str) -> str:
        parts = domain.split('.')
        dn = ",".join([f"DC={part}" for part in parts])
        return dn

    def run(self, target_ip: str, domain: str, username: str = None, password: str = None) -> List[Dict[str, Any]]:
        findings = []
        
        if not username or not password:
            return []

        try:
            target_url = f"ldap://{target_ip}"
            base_dn = self._convert_domain_to_dn(domain)
            
            connection = ldap.LDAPConnection(target_url, baseDN=base_dn)
            connection.login(username, password)

            print(f"    [*] DEBUG: Scanning ALL users in {base_dn}...")
            
            search_filter = "(&(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))"
            attributes = ['sAMAccountName', 'servicePrincipalName']
            
            try:
                results = connection.search(
                    searchFilter=search_filter, 
                    attributes=attributes, 
                    sizeLimit=0,
                    scope=2 
                )
            except ldap.LDAPSearchError:
                return []

            user_count = 0
            
            for item in results:
                # Robust parsing logic (flat list check)
                if str(type(item)).find('SearchResultEntry') == -1:
                    continue

                user_count += 1
                username_str = "Unknown"
                spns = []
                
                try:
                    search_attributes = item['attributes']

                    for attribute in search_attributes:
                        attr_type = str(attribute['type'])
                        
                        if attr_type == 'sAMAccountName':
                            if len(attribute['vals']) > 0:
                                val = attribute['vals'][0]
                                username_str = val.decode('utf-8') if isinstance(val, bytes) else str(val)
                        
                        elif attr_type == 'servicePrincipalName':
                            for val in attribute['vals']:
                                spn_str = val.decode('utf-8') if isinstance(val, bytes) else str(val)
                                spns.append(spn_str)
                    
                    # --- THE FIX: FILTER OUT MACHINE ACCOUNTS ---
                    # If username ends with '$', it's a computer. Skip it.
                    if username_str.endswith('$'):
                        continue

                    # If valid user with SPNs found:
                    if username_str != "Unknown" and len(spns) > 0:
                        print(f"    [!] TARGET FOUND: {username_str}")
                        findings.append({
                            "type": "vulnerability_found",
                            "vulnerability": "Kerberoasting",
                            "target_user": username_str,
                            "target_spns": spns,
                            "description": f"User '{username_str}' is a Service Account!",
                            "status": "VULNERABLE",
                            "action": "Ready to request TGS."
                        })
                        
                except Exception:
                    continue

            print(f"    [*] DEBUG: Scanned {user_count} entries.")

        except Exception as e:
            findings.append({
                "type": "error",
                "status": "ERROR",
                "description": f"Scanner Error: {str(e)}"
            })

        return findings
