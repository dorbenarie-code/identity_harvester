import socket
from typing import List, Dict, Any
from modules.interface import IAttackModule

class SMBConnectionCheck(IAttackModule):
    """
    Module to verify basic connectivity to the Domain Controller via SMB (Port 445).
    Acts as a 'Gatekeeper' - if this fails, other modules might fail too.
    """

    def get_name(self) -> str:
        return "SMB Connectivity Check"

    def get_description(self) -> str:
        return "Checks if port 445 is open on the target DC."

    def run(self, target_ip: str, domain: str, username: str = None, password: str = None) -> List[Dict[str, Any]]:
        findings = []
        
        try:
            
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                result = sock.connect_ex((target_ip, 445))
                
                if result == 0:
                    findings.append({
                        "type": "network_port",
                        "port": 445,
                        "status": "OPEN",
                        "description": "SMB Service is reachable via TCP/445",
                        "severity": "INFO" 
                    })
            
            return findings

        except Exception as e:
            # בגרסה מתקדמת יותר נרצה לרשום את השגיאה ללוג
            # print(f"[!] Debug: Error checking SMB: {e}") 
            return []
