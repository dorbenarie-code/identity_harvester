from modules.interface import IAttackModule
from typing import List, Dict, Any
from impacket.ldap import ldap

class ASREPScanner(IAttackModule):
    """
    Module to scan for users vulnerable to AS-REP Roasting via LDAP.
    Fixed: Correctly iterates over flat SearchResultEntry objects.
    """

    def get_name(self) -> str:
        return "AS-REP Roasting Vulnerability Scanner"

    def get_description(self) -> str:
        return "Scans all users and checks the UAC flag locally."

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

            print(f"    [*] DEBUG: Searching in {base_dn}...")
            
            try:
                results = connection.search(
                    searchFilter="(&(objectCategory=person)(objectClass=user))",
                    attributes=['sAMAccountName', 'userAccountControl'],
                    sizeLimit=0,
                    scope=2 # Subtree
                )
            except ldap.LDAPSearchError:
                return []

            user_count = 0
            
            # --- FINAL PARSING LOGIC (FLAT LIST) ---
            for item in results:
                # We skip references or non-entry items if they appear
                if str(type(item)).find('SearchResultEntry') == -1:
                    continue

                user_count += 1
                username_str = "Unknown"
                uac_val = 0
                
                try:
                    # In Impacket, we access the 'attributes' field directly
                    search_attributes = item['attributes']

                    for attribute in search_attributes:
                        attr_type = str(attribute['type'])
                        
                        if len(attribute['vals']) > 0:
                            val = attribute['vals'][0]
                            
                            if attr_type == 'sAMAccountName':
                                # Handle bytes decoding safely
                                username_str = val.decode('utf-8') if isinstance(val, bytes) else str(val)
                            
                            elif attr_type == 'userAccountControl':
                                try:
                                    uac_val = int(val)
                                except:
                                    uac_val = 0
                    
                    # --- VULNERABILITY CHECK ---
                    # UF_DONT_REQUIRE_PREAUTH = 4194304
                    if uac_val & 4194304:
                        findings.append({
                            "type": "vulnerability_found",
                            "vulnerability": "AS-REP Roasting",
                            "target_user": username_str,
                            "description": f"User '{username_str}' allows login without Pre-Authentication!",
                            "status": "VULNERABLE",
                            "action": "Ready to attack."
                        })
                        
                except Exception:
                    continue

            print(f"    [*] DEBUG: Scanned {user_count} user objects.")

        except Exception as e:
            findings.append({
                "type": "error",
                "status": "ERROR",
                "description": f"Scanner Error: {str(e)}"
            })

        return findings
