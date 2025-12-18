
"""
Generador de patrones inteligentes para ataques WiFi
Incluye la clase PatternGenerator como módulo independiente
"""

import sys
import os

# Agregar el directorio del proyecto al path para imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from config.patterns import PatternGenerator
except ImportError:
    # Si falla la importación, crear una clase PatternGenerator básica
    class PatternGenerator:
        """Clase básica de PatternGenerator como fallback"""
        
        def generate_common_attack_patterns(self, essid=None, bssid=None):
            """Genera patrones básicos para ataques"""
            patterns = []
            
            # Patrones básicos
            patterns.extend([
                "12345678", "password", "admin", "123456789", "qwerty",
                "12345", "123456", "admin123", "password123", "1234567890"
            ])
            
            # Patrones basados en ESSID
            if essid:
                patterns.extend([
                    essid,
                    essid + "123",
                    essid + "2024",
                    essid.lower(),
                    essid.upper(),
                    essid + "1",
                    essid + "12",
                    essid + "123"
                ])
            
            # Patrones numéricos comunes
            patterns.extend([
                "00000000", "11111111", "22222222", "33333333",
                "2023", "2024", "2025", "123456789"
            ])
            
            return patterns

__all__ = ['PatternGenerator']
