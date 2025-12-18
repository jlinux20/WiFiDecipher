"""
Análisis de handshakes WiFi
Extrae información clave de archivos .cap/.pcap para optimizar ataques
"""

import subprocess
import re
import os
from typing import Dict, List, Optional, Tuple

class HandshakeAnalyzer:
    """Analizador especializado de handshakes WiFi"""
    
    def __init__(self):
        self.tools = {
            'aircrack': '/usr/bin/aircrack-ng',
            'tshark': '/usr/bin/tshark',
            'cowpatty': '/usr/bin/cowpatty',
            'pyrit': '/usr/bin/pyrit'
        }
    
    def check_handshake_validity(self, cap_file: str) -> Dict:
        """
        Verifica si un archivo .cap contiene handshakes válidos
        Retorna información detallada sobre el archivo
        """
        info = {
            'valid': False,
            'total_packets': 0,
            'networks': [],
            'handshakes': [],
            'encryption_types': [],
            'file_size': 0,
            'errors': []
        }
        
        if not os.path.exists(cap_file):
            info['errors'].append("Archivo no encontrado")
            return info
        
        info['file_size'] = os.path.getsize(cap_file)
        
        # Verificar que el archivo es válido con tshark
        try:
            result = subprocess.run([
                'tshark', '-r', cap_file, '-Y', 'wlan.fc.type_subtype==0x00cc',
                '-T', 'fields', '-e', 'wlan.bssid', '-e', 'wlan.essid'
            ], capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                unique_networks = {}
                
                for line in lines:
                    if line and '\t' in line:
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            bssid = parts[0].strip()
                            essid = parts[1].strip() if len(parts) > 1 else ""
                            
                            if bssid and bssid not in unique_networks:
                                unique_networks[bssid] = essid
                
                info['networks'] = [{'bssid': k, 'essid': v} for k, v in unique_networks.items()]
                info['valid'] = len(info['networks']) > 0
                
        except Exception as e:
            info['errors'].append(f"Error con tshark: {str(e)}")
        

        # Verificar con aircrack-ng para obtener información más detallada
        try:
            result = subprocess.run([
                'aircrack-ng', cap_file
            ], capture_output=True, text=True, timeout=30)
            
            output = result.stdout + result.stderr
            
            # Analizar el output línea por línea
            lines = output.split('\n')
            current_bssid = None
            current_essid = None
            current_encryption = 'Unknown'
            
            for line in lines:
                line = line.strip()
                

                # Buscar líneas con BSSID y ESSID
                if re.match(r'^\s*\d+\s+([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', line):
                    parts = line.split()
                    if len(parts) >= 3:
                        bssid = parts[1]
                        
                        # Extraer ESSID - puede tener espacios, está antes de "Encryption"
                        encryption_start = line.find('WPA') if 'WPA' in line else line.find('WEP')
                        if encryption_start > 0:
                            # Extraer ESSID entre BSSID y Encryption
                            essid = line[len(parts[0]) + len(bssid) + 2:encryption_start].strip()
                        else:
                            essid = ' '.join(parts[2:]) if len(parts) > 2 else ""
                        
                        encryption = self._extract_encryption_type_from_line(line)
                        handshake_count = self._count_handshakes_from_line(line)
                        
                        handshake_info = {
                            'bssid': bssid,
                            'essid': essid,
                            'encryption': encryption,
                            'handshake_count': handshake_count
                        }
                        info['handshakes'].append(handshake_info)
                        
                        # Agregar tipo de encriptación si no existe
                        if encryption and encryption not in info['encryption_types']:
                            info['encryption_types'].append(encryption)
            
            # Verificar si realmente tiene handshakes válidos
            has_valid_handshakes = any(h['handshake_count'] > 0 for h in info['handshakes'])
            info['valid'] = has_valid_handshakes
                
        except Exception as e:
            info['errors'].append(f"Error con aircrack-ng: {str(e)}")
        
        return info
    
    def _extract_encryption_type(self, aircrack_output: str, bssid: str) -> str:
        """Extrae el tipo de encriptación de la red"""
        lines = aircrack_output.split('\n')
        
        for line in lines:
            if bssid in line:
                # Buscar patrones de encriptación
                if 'WPA' in line:
                    if 'WPA2' in line:
                        return 'WPA2'
                    elif 'WPA3' in line:
                        return 'WPA3'
                    else:
                        return 'WPA'
                elif 'WEP' in line:
                    return 'WEP'
                elif 'Open' in line:
                    return 'Open'
        
        return 'Unknown'
    
    def _count_handshakes(self, aircrack_output: str, bssid: str) -> int:
        """Cuenta cuántos handshakes se encontraron para un BSSID"""
        # Buscar la línea que contiene el BSSID y "handshake"
        lines = aircrack_output.split('\n')
        
        for line in lines:
            if bssid in line and 'handshake' in line.lower():
                # Buscar número de handshakes
                handshake_match = re.search(r'(\d+)\s*handshake', line, re.IGNORECASE)
                if handshake_match:
                    return int(handshake_match.group(1))
        
        return 0
    
    def get_network_info(self, cap_file: str) -> Dict:
        """
        Obtiene información detallada de todas las redes en el archivo
        """
        info = {
            'total_networks': 0,
            'wpa_networks': 0,
            'wep_networks': 0,
            'open_networks': 0,
            'networks_with_handshakes': [],
            'best_target': None
        }
        
        handshake_info = self.check_handshake_validity(cap_file)
        
        if not handshake_info['valid']:
            return info
        
        info['total_networks'] = len(handshake_info['networks'])
        
        for handshake in handshake_info['handshakes']:
            net_info = {
                'bssid': handshake['bssid'],
                'essid': handshake['essid'],
                'encryption': handshake['encryption'],
                'handshake_count': handshake['handshake_count'],
                'priority': 0
            }
            
            # Asignar prioridad según el tipo de encriptación
            if handshake['encryption'] in ['WPA', 'WPA2', 'WPA3']:
                info['wpa_networks'] += 1
                net_info['priority'] = 3 if handshake['handshake_count'] > 0 else 2
            elif handshake['encryption'] == 'WEP':
                info['wep_networks'] += 1
                net_info['priority'] = 1
            elif handshake['encryption'] == 'Open':
                info['open_networks'] += 1
                net_info['priority'] = 0
            
            # Solo incluir redes con handshakes válidos
            if handshake['handshake_count'] > 0:
                info['networks_with_handshakes'].append(net_info)
        
        # Seleccionar el mejor objetivo (prioridad más alta)
        if info['networks_with_handshakes']:
            info['best_target'] = max(info['networks_with_handshakes'], key=lambda x: x['priority'])
        
        return info
    
    def extract_target_bssids(self, cap_file: str) -> List[str]:
        """Extrae BSSIDs de redes con handshakes válidos"""
        network_info = self.get_network_info(cap_file)
        
        target_bssids = []
        for network in network_info['networks_with_handshakes']:
            if network['handshake_count'] > 0:
                target_bssids.append(network['bssid'])
        
        return target_bssids
    
    def verify_target_network(self, cap_file: str, target_bssid: str) -> Dict:
        """
        Verifica si un BSSID específico tiene un handshake válido
        """
        info = {
            'valid': False,
            'essid': '',
            'encryption': 'Unknown',
            'handshake_count': 0,
            'recommendations': []
        }
        
        handshake_info = self.check_handshake_validity(cap_file)
        
        for handshake in handshake_info['handshakes']:
            if handshake['bssid'].upper() == target_bssid.upper():
                info['valid'] = handshake['handshake_count'] > 0
                info['essid'] = handshake['essid']
                info['encryption'] = handshake['encryption']
                info['handshake_count'] = handshake['handshake_count']
                
                # Generar recomendaciones
                if not info['valid']:
                    info['recommendations'].append("No se detectó handshake válido")
                    info['recommendations'].append("Intenta capturar más paquetes")
                elif info['encryption'] in ['WPA', 'WPA2']:
                    info['recommendations'].append("Ideal para ataques de diccionario")
                    info['recommendations'].append("Usa contraseñas por defecto primero")
                elif info['encryption'] == 'WEP':
                    info['recommendations'].append("WEP es vulnerable a ataques automáticos")
                    info['recommendations'].append("Considera usar aircrack-ng directamente")
                
                break
        
        return info
    
    def suggest_attack_strategy(self, cap_file: str, target_bssid: str = None) -> Dict:
        """
        Sugiere la mejor estrategia de ataque basada en el análisis
        """
        strategy = {
            'recommended_tools': [],
            'attack_phases': [],
            'expected_difficulty': 'unknown',
            'estimated_time': 'unknown',
            'priority_actions': []
        }
        
        if target_bssid:
            target_info = self.verify_target_network(cap_file, target_bssid)
        else:
            network_info = self.get_network_info(cap_file)
            target_info = network_info.get('best_target', {})
        
        if not target_info or not target_info.get('valid'):
            strategy['attack_phases'] = [
                "1. Verificar calidad del handshake",
                "2. Re-capturar si es necesario", 
                "3. Intentar con diferentes herramientas"
            ]
            return strategy
        
        encryption = target_info.get('encryption', 'Unknown')
        
        # Estrategias específicas por tipo de encriptación
        if encryption in ['WPA', 'WPA2', 'WPA3']:
            strategy['recommended_tools'] = ['aircrack-ng', 'hashcat', 'cowpatty']
            strategy['attack_phases'] = [
                "1. Ataques sin diccionario (contraseñas por defecto)",
                "2. Patrones inteligentes basados en ESSID/BSSID",
                "3. Diccionario pequeño (top 1000 contraseñas)",
                "4. Diccionario mediano (top 10000 contraseñas)",
                "5. Diccionario completo (rockyou.txt)"
            ]
            strategy['expected_difficulty'] = 'medium'
            strategy['estimated_time'] = '5 minutos - 2 horas'
            
        elif encryption == 'WEP':
            strategy['recommended_tools'] = ['aircrack-ng', 'korek-chopchop']
            strategy['attack_phases'] = [
                "1. Verificar tráfico suficiente",
                "2. Usar ataque automático de WEP",
                "3. Si falla, ataque chopchop",
                "4. Último recurso: fragmentación"
            ]
            strategy['expected_difficulty'] = 'low'
            strategy['estimated_time'] = '2-10 minutos'
        

        # Priorizar acciones
        strategy['priority_actions'] = [
            f"Objetivo: {target_info.get('essid', 'Unknown')} ({target_info.get('bssid', 'Unknown')})",
            f"Tipo: {encryption} con {target_info.get('handshake_count', 0)} handshakes",
            "Comenzar con ataques sin diccionario",
            "Usar wordlists progresivos"
        ]
        
        return strategy
    
    def _extract_encryption_type_from_line(self, line: str) -> str:
        """Extrae el tipo de encriptación de una línea específica"""
        line_upper = line.upper()
        
        if 'WPA2' in line_upper:
            return 'WPA2'
        elif 'WPA3' in line_upper:
            return 'WPA3'
        elif 'WPA' in line_upper:
            return 'WPA'
        elif 'WEP' in line_upper:
            return 'WEP'
        elif 'OPEN' in line_upper:
            return 'Open'
        
        return 'Unknown'
    
    def _count_handshakes_from_line(self, line: str) -> int:
        """Cuenta handshakes en una línea específica"""
        line_lower = line.lower()
        
        # Buscar patrones de handshake
        handshake_patterns = [
            r'(\d+)\s*handshake',
            r'handshake.*?(\d+)',
            r'\((\d+)\s*handshake\)',
            r'handshake\s*\(\d+\)',
            r'\(\d+\s*handshake\)'
        ]
        
        for pattern in handshake_patterns:
            import re
            match = re.search(pattern, line_lower)
            if match:
                if match.group(1).isdigit():
                    return int(match.group(1))
                else:
                    # Si encuentra "handshake" pero no número, asumir 1
                    return 1
        
        # Si no encuentra patrón específico pero tiene WPA y handshake en la línea
        if 'wpa' in line_lower and 'handshake' in line_lower:
            return 1
        
        return 0
