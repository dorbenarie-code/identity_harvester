from abc import ABC, abstractmethod
from typing import List, Dict, Any

class IAttackModule(ABC):
    """
    Interface for all attack modules.
    Adheres to the Open/Closed Principle (OCP).
    """

    @abstractmethod
    def get_name(self) -> str:
        """Returns the name of the attack module."""
        pass

    @abstractmethod
    def get_description(self) -> str:
        """Returns a brief description of what the module does."""
        pass

    @abstractmethod
    def run(self, target_ip: str, domain: str, username: str = None, password: str = None) -> List[Dict[str, Any]]:
        """
        Executes the attack logic.
        
        Args:
            target_ip (str): The IP address of the Domain Controller.
            domain (str): The target domain (e.g., cyberlab.local).
            username (str, optional): Username for initial connection.
            password (str, optional): Password for initial connection.
            
        Returns:
            List[Dict[str, Any]]: A list of findings (dictionaries). 
                                  Returns an empty list [] if nothing is found.
                                  Raises an exception on connection failure.
        """
        pass
