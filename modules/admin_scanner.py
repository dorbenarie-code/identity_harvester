from modules.interface import IAttackModule
from typing import List, Dict, Any
from impacket.ldap import ldap

class AdminScanner(IAttackModule):
    """
    Module to identify High Value Targets (Domain Admins).
    Robust implementation handling various AD configurations and object types.
    """

    def get_name(self) -> str:
        return "Domain Admin Hunter"

    def get_description(self) -> str:
        return "Enumerates Domain Admins (Recursive check)."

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
            
            # Connect
            connection = ldap.LDAPConnection(target_url, baseDN=base_dn)
            connection.login(username, password, domain)

            # Define Group DN
            # In a production tool, we might add dynamic resolution here, 
            # but for this lab, CN=Users is the standard location.
            group_dn = f"CN=Domain Admins,CN=Users,{base_dn}"

            # Filter: Find users who are members of Domain Admins (Recursive)
            # OID 1.2.840.113556.1.4.1941 enables recursive 'memberOf' lookup
            search_filter = f"(&(memberOf:1.2.840.113556.1.4.1941:={group_dn})(objectCategory=person)(objectClass=user))"
            
            attributes = ['sAMAccountName', 'description', 'distinguishedName']
            
            # Execute Search
            results = connection.search(searchFilter=search_filter, attributes=attributes, sizeLimit=0)
            
            # --- Parsing Logic ---
            for item in results:
                # Robust Type Checking: Check type by name to avoid Impacket import errors
                if type(item).__name__ != 'SearchResultEntry':
                    continue

                target_user = "Unknown"
                desc = "No description"
                user_dn = "Unknown"

                # Iterate over attributes safely
                try:
                    attributes_list = item['attributes']
                except:
                    continue

                for attr in attributes_list:
                    # Decode Type
                    attr_type = str(attr['type'])
                    
                    # Decode Value (Handle bytes vs string)
                    if len(attr['vals']) > 0:
                        val = attr['vals'][0]
                        if isinstance(val, bytes):
                            val = val.decode('utf-8', errors='ignore')
                        else:
                            val = str(val)
                    else:
                        val = ""

                    # Map to known fields
                    if attr_type == 'sAMAccountName':
                        target_user = val
                    elif attr_type == 'description':
                        desc = val
                    elif attr_type == 'distinguishedName':
                        user_dn = val

                # Add Finding
                if target_user != "Unknown":
                    findings.append({
                        "type": "high_value_target",
                        "target_user": target_user,
                        "description": f"Domain Admin Identified: {target_user}",
                        "details": f"DN: {user_dn}",
                        "status": "TARGET"
                    })

        except Exception as e:
            findings.append({
                "type": "error",
                "description": f"Admin Scanner Error: {str(e)}"
            })

        return findings
