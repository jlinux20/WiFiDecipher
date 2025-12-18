"""
Contraseñas por defecto más comunes para redes WiFi
Organizadas por popularidad y frecuencia de uso
"""

# Las 50 contraseñas WiFi más comunes según estudios de seguridad
DEFAULT_WIFI_PASSWORDS = [
    # Top 20 contraseñas más utilizadas
    "12345678",
    "password",
    "123456789",
    "qwerty123",
    "1234567890",
    "admin123",
    "admin",
    "password1",
    "12345",
    "qwerty",
    "1234567",
    "letmein",
    "welcome",
    "monkey",
    "12345678901",
    "password123",
    "admin@123",
    "password@123",
    "123123",
    "88888888",
    
    # Variaciones numéricas comunes
    "1234",
    "123456",
    "00000000",
    "11111111",
    "22222222",
    "33333333",
    "44444444",
    "55555555",
    "66666666",
    "77777777",
    "99999999",
    
    # Patrones comunes específicos de redes
    "wifi123",
    "wifi1234",
    "wireless",
    "internet",
    "internet123",
    "homewifi",
    "homewifi123",
    "linksys",
    "netgear",
    "tplink",
    
    # Patrones con el nombre de la red
    # (se generarán dinámicamente basado en el ESSID)
    
    # Años y fechas
    "2023",
    "2024",
    "2025",
    "20201234",
    "20211234",
    "20221234",
    "20231234",
    "20241234",
    
    # Nombres comunes
    "usuario",
    "usuario123",
    "cliente",
    "cliente123",
    "guest",
    "guest123",
    "root",
    "root123",
    "administrator",
    "administrator123"
]

# Contraseñas específicas por tipo de dispositivo/red
DEVICE_SPECIFIC_PASSWORDS = {
    "router_brand": {
        "linksys": ["linksys", "admin", "password", "1234"],
        "netgear": ["netgear", "admin", "password", "1234"],
        "tplink": ["tplink", "admin", "password", "1234"],
        "dlink": ["dlink", "admin", "password", "1234"],
        "asus": ["asus", "admin", "password", "1234"],
        "belkin": ["belkin", "admin", "password", "1234"],
        "ubiquiti": ["ubiquiti", "admin", "password", "1234"],
        "mikrotik": ["mikrotik", "admin", "password", "1234"]
    },
    
    "isp_common": {
        "telmex": ["telmex123", "infinitum", "telmex"],
        "telefonica": ["telefonica", "movistar", "telefonica123"],
        "vodafone": ["vodafone", "vodafone123"],
        "orange": ["orange", "orange123"],
        "claro": ["claro", "claro123"],
        "att": ["att", "att123"],
        "verizon": ["verizon", "verizon123"],
        "comcast": ["comcast", "comcast123"]
    },
    
    "mobile_hotspot": {
        "android": ["android", "android123"],
        "iphone": ["iphone", "iphone123"],
        "samsung": ["samsung", "samsung123"],
        "huawei": ["huawei", "huawei123"]
    }
}

# Patrones de generación basados en información de red
def generate_password_variations(essid, bssid=None):
    """Genera variaciones de contraseña basadas en ESSID y BSSID"""
    variations = []
    
    if essid:
        # Variaciones del ESSID
        variations.extend([
            essid,
            essid + "123",
            essid + "1234",
            essid + "2023",
            essid + "2024",
            essid + "2025",
            essid + "_123",
            essid + "_1234",
            essid.upper(),
            essid.lower(),
            f"{essid}{len(essid)}",  # ESSID + longitud
        ])
        
        # Si contiene números, probar variaciones
        if any(char.isdigit() for char in essid):
            base_essid = ''.join(char for char in essid if not char.isdigit())
            variations.extend([
                base_essid,
                base_essid + "123",
                base_essid + "1234"
            ])
    
    if bssid:
        # Extraer información del BSSID
        mac_parts = bssid.replace(':', '').upper()
        
        # Últimos 4 dígitos del MAC como contraseña
        variations.extend([
            mac_parts[-4:],
            mac_parts[-6:],
            mac_parts[-8:],
        ])
        
        # OUI (primeros 3 bytes) como base
        oui = mac_parts[:6]
        variations.extend([
            oui,
            oui + "123",
            oui + "1234",
            oui.lower()
        ])
    
    return list(set(variations))  # Eliminar duplicados

# Contraseñas extremadamente comunes para redes corporativas
CORPORATE_COMMON = [
    "company",
    "company123",
    "office",
    "office123",
    "work",
    "work123",
    "business",
    "business123",
    "corporate",
    "corporate123",
    "wifi",
    "wifi123",
    "wireless",
    "wireless123",
    "network",
    "network123",
    "lan",
    "lan123",
    "internet",
    "internet123"
]

# Todas las contraseñas por defecto combinadas
ALL_DEFAULT_PASSWORDS = (
    DEFAULT_WIFI_PASSWORDS + 
    CORPORATE_COMMON +
    [item for sublist in DEVICE_SPECIFIC_PASSWORDS.values() 
     for sublist in sublist.values() for item in sublist]
)
