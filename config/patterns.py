"""
Patrones inteligentes para generación de contraseñas sin diccionario
Basados en heurísticas y análisis de comportamiento humano
"""

import re
import string
from datetime import datetime

class PatternGenerator:
    """Generador de patrones inteligentes para ataques sin diccionario"""
    
    def __init__(self):
        self.current_year = datetime.now().year
        self.common_years = list(range(2000, self.current_year + 2))
        
        # Patrones numéricos comunes
        self.numeric_patterns = [
            # Secuencias simples
            "12345678",
            "01234567", 
            "11111111",
            "22222222",
            "33333333",
            "44444444",
            "55555555",
            "66666666",
            "77777777",
            "88888888",
            "99999999",
            "00000000",
            
            # Patrones incrementales
            "13579135",
            "24681357",
            "98765432",
            "87654321",
            
            # Números de teléfono comunes
            "1234567890",
            "0987654321",
            "12345678901",
            "98765432109"
        ]
        
        # Patrones alfanuméricos comunes
        self.alphanumeric_patterns = [
            # Combos de letras y números
            "abc123",
            "abc123456",
            "abcd1234",
            "password123",
            "password123456",
            "admin123",
            "admin123456",
            "user123",
            "user123456",
            
            # Patrones de teclado
            "qwerty123",
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm123",
            
            # Palabras + números
            "welcome123",
            "hello123",
            "test123",
            "guest123",
            "default123",
            "pass123",
            "key123",
            "wifi123"
        ]
        
        # Patrones temporales
        self.temporal_patterns = [
            # Años actuales
            str(self.current_year),
            str(self.current_year - 1),
            str(self.current_year - 2),
            f"{self.current_year}123",
            f"{self.current_year-1}123",
            
            # Fechas en formato común
            f"{self.current_year}01",
            f"{self.current_year}12",
            f"{self.current_year-1}12",
            
            # Patrones de estación
            "spring2023",
            "summer2023", 
            "autumn2023",
            "winter2023",
            "spring2024",
            "summer2024",
            "autumn2024", 
            "winter2024"
        ]

    def extract_info_from_essid(self, essid):
        """Extrae información útil del ESSID para generar patrones"""
        info = {
            'clean_name': '',
            'has_numbers': False,
            'has_underscore': False,
            'length': 0,
            'contains_words': []
        }
        
        if not essid:
            return info
        
        # Limpiar el ESSID
        clean_essid = re.sub(r'[^a-zA-Z0-9\s_]', '', essid)
        info['clean_name'] = clean_essid
        info['length'] = len(essid)
        
        # Detectar características
        info['has_numbers'] = any(char.isdigit() for char in essid)
        info['has_underscore'] = '_' in essid
        
        # Extraer palabras comunes
        words = re.findall(r'[a-zA-Z]{3,}', clean_essid.lower())
        info['contains_words'] = words
        
        # Palabras clave que indican tipo de red
        keywords = {
            'home': ['home', 'house', 'casa'],
            'office': ['office', 'work', 'empresa', 'business'],
            'guest': ['guest', 'invitado', 'visit'],
            'public': ['public', 'wifi', 'internet', 'free'],
            'router_brand': ['linksys', 'netgear', 'tplink', 'dlink', 'asus'],
            'isp': ['telmex', 'infinitum', 'movistar', 'vodafone', 'orange'],
            'mobile': ['iphone', 'android', 'samsung', 'huawei']
        }
        
        info['network_type'] = []
        for category, words_list in keywords.items():
            if any(word in clean_essid.lower() for word in words_list):
                info['network_type'].append(category)
        
        return info

    def generate_patterns_from_essid(self, essid):
        """Genera patrones específicos basados en el ESSID"""
        patterns = []
        
        if not essid:
            return patterns
        
        info = self.extract_info_from_essid(essid)
        clean_name = info['clean_name']
        
        if not clean_name:
            return patterns
        
        # Patrones básicos del nombre
        patterns.extend([
            clean_name,
            clean_name + "123",
            clean_name + "1234", 
            clean_name + "2023",
            clean_name + "2024",
            clean_name + "2025",
            clean_name + "_123",
            clean_name + "_1234",
            clean_name.upper(),
            clean_name.lower(),
            clean_name.capitalize(),
            f"{clean_name}{len(clean_name)}",  # Nombre + longitud
        ])
        
        # Si el ESSID contiene números, probar sin ellos
        if info['has_numbers']:
            base_name = ''.join(char for char in clean_name if not char.isdigit())
            if base_name and len(base_name) >= 3:
                patterns.extend([
                    base_name,
                    base_name + "123",
                    base_name + "1234"
                ])
        
        # Patrones específicos por tipo de red
        for network_type in info['network_type']:
            if network_type == 'home':
                patterns.extend([
                    "home123",
                    "home1234", 
                    "hogar123",
                    "casa123"
                ])
            elif network_type == 'office':
                patterns.extend([
                    "office123",
                    "office1234",
                    "trabajo123",
                    "empresa123"
                ])
            elif network_type == 'guest':
                patterns.extend([
                    "guest123",
                    "guest1234",
                    "invitado123",
                    "visit123"
                ])
            elif network_type == 'public':
                patterns.extend([
                    "wifi123",
                    "wifi1234",
                    "internet123",
                    "free123"
                ])
        
        # Patrones con información contextual
        if 'wifi' in clean_name.lower():
            patterns.extend([
                "password",
                "password123",
                "password1234"
            ])
        
        return list(set(patterns))  # Eliminar duplicados

    def generate_patterns_from_bssid(self, bssid):
        """Genera patrones basados en el BSSID (MAC address)"""
        patterns = []
        
        if not bssid:
            return patterns
        
        # Limpiar el BSSID
        mac_clean = bssid.replace(':', '').replace('-', '').replace('.', '').upper()
        
        if len(mac_clean) < 12:
            return patterns
        
        # Extraer partes del MAC
        oui = mac_clean[:6]  # Organizationally Unique Identifier
        nic = mac_clean[6:]  # Network Interface Controller specific
        
        # Patrones comunes basados en MAC
        patterns.extend([
            # Últimos dígitos del MAC
            mac_clean[-4:],    # Últimos 4
            mac_clean[-6:],    # Últimos 6  
            mac_clean[-8:],    # Últimos 8
            
            # Variaciones del OUI
            oui,
            oui.lower(),
            oui + "123",
            oui + "1234",
            
            # Combinaciones con números
            oui + "1",
            oui + "12", 
            oui + "123",
            oui + nic[-2:],
            oui + nic[-4:],
            
            # Patrones de fabricante (si se puede detectar)
            self._get_manufacturer_patterns(oui)
        ])
        
        # Eliminar duplicados y elementos vacíos
        patterns = [p for p in patterns if p]
        
        return list(set(patterns))

    def _get_manufacturer_patterns(self, oui):
        """Detecta fabricante y genera patrones específicos"""
        # OUI Database simplificada (primeros 3 bytes)
        manufacturers = {
            '00:50:56': ['vmware', 'vmware123'],
            '00:0C:29': ['vmware', 'vmware123'],
            '00:15:5D': ['hyperv', 'hyperv123'],
            '08:00:27': ['virtualbox', 'virtualbox123'],
            '00:03:FF': ['virtualbox', 'virtualbox123'],
            '00:1B:44': ['netgear', 'netgear123'],
            '00:26:BB': ['netgear', 'netgear123'],
            '00:14:BF': ['linksys', 'linksys123'],
            '00:1A:11': ['linksys', 'linksys123'],
            '00:18:4D': ['dlink', 'dlink123'],
            '00:1C:F0': ['dlink', 'dlink123'],
            '00:17:3F': ['tplink', 'tplink123'],
            'EC:08:6B': ['tplink', 'tplink123'],
            '00:11:32': ['asus', 'asus123'],
            '30:85:A9': ['asus', 'asus123'],
            '00:24:7E': ['belkin', 'belkin123'],
            '00:22:75': ['belkin', 'belkin123']
        }
        
        return manufacturers.get(oui, [])

    def generate_common_attack_patterns(self, essid=None, bssid=None):
        """Genera todos los patrones de ataque posibles"""
        all_patterns = []
        
        # Patrones básicos
        all_patterns.extend(self.numeric_patterns)
        all_patterns.extend(self.alphanumeric_patterns)
        all_patterns.extend(self.temporal_patterns)
        
        # Patrones específicos del ESSID
        if essid:
            all_patterns.extend(self.generate_patterns_from_essid(essid))
        
        # Patrones específicos del BSSID
        if bssid:
            all_patterns.extend(self.generate_patterns_from_bssid(bssid))
        
        # Patrones adicionales comunes
        additional_patterns = [
            # Nombres muy comunes
            "password",
            "password1", 
            "password123",
            "password1234",
            "admin",
            "admin1",
            "admin123",
            "admin1234",
            "user",
            "user1",
            "user123",
            "user1234",
            
            # Patrones de prueba
            "test",
            "test123",
            "test1234",
            "testing",
            "testing123",
            
            # Patrones de acceso
            "access",
            "access123",
            "login",
            "login123",
            
            # Patrones de seguridad
            "secure",
            "secure123",
            "security",
            "security123"
        ]
        
        all_patterns.extend(additional_patterns)
        
        # Filtrar y limpiar patrones
        valid_patterns = []
        for pattern in all_patterns:
            # Solo patrones con longitud válida (8-63 caracteres para WPA)
            if 8 <= len(pattern) <= 63:
                valid_patterns.append(pattern)
        
        # Eliminar duplicados manteniendo orden
        unique_patterns = []
        seen = set()
        for pattern in valid_patterns:
            if pattern not in seen:
                unique_patterns.append(pattern)
                seen.add(pattern)
        
        return unique_patterns

    def save_patterns_to_file(self, patterns, filename):
        """Guarda los patrones en un archivo temporal"""
        with open(filename, 'w') as f:
            for pattern in patterns:
                f.write(f"{pattern}\n")
        
        return filename
