"""
Configuración de wordlists para WiFiDecipher
Organiza las wordlists disponibles en el sistema
"""

import os
from typing import List, Dict

class WordlistConfig:
    """Configuración y gestión de wordlists"""
    
    def __init__(self):
        # Ubicaciones comunes de wordlists en Kali Linux
        self.wordlist_locations = {
            # Kali Linux wordlists
            '/usr/share/wordlists/': [
                'rockyou.txt',
                'rockyou.txt.gz', 
                'fasttrack.txt',
                'dirb/common.txt',
                'dirb/big.txt',
                'dirb/small.txt',
                'metasploit/password.lst'
            ],
            
            # SecLists
            '/usr/share/seclists/Passwords/': [
                'Common-Credentials/10-million-password-list-top-1000.txt',
                'Common-Credentials/10-million-password-list-top-10000.txt',
                'Common-Credentials/common-passwords.txt',
                'Leaked-Databases/rockyou-75.txt',
                'Leaked-Databases/rockyou-15.txt',
                'Leaked-Databases/rockyou.txt.tar.gz'
            ],
            
            # Wordlists adicionales
            '/opt/wordlists/': [
                'common.txt',
                'top10000.txt',
                'custom.txt'
            ]
        }
    
    def get_progressive_wordlists(self) -> List[Dict]:
        """Retorna wordlists organizadas progresivamente"""
        progressive_lists = []
        
        # Nivel 1: Muy pequeños (1-5 segundos)
        tiny_lists = [
            {
                'name': 'Fasttrack Compact',
                'path': '/usr/share/wordlists/fasttrack.txt',
                'size': 'tiny',
                'priority': 1,
                'estimated_time': '1-3s',
                'description': 'Lista rápida de contraseñas comunes'
            }
        ]
        
        # Nivel 2: Pequeños (5-30 segundos) 
        small_lists = [
            {
                'name': 'Dirb Common',
                'path': '/usr/share/wordlists/dirb/common.txt',
                'size': 'small', 
                'priority': 2,
                'estimated_time': '5-15s',
                'description': 'Palabras comunes de directorios web'
            },
            {
                'name': 'SecLists Top 1000',
                'path': '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt',
                'size': 'small',
                'priority': 3,
                'estimated_time': '10-30s', 
                'description': 'Top 1000 contraseñas más usadas'
            },
            {
                'name': 'Metasploit Passwords',
                'path': '/usr/share/wordlists/metasploit/password.lst',
                'size': 'small',
                'priority': 4,
                'estimated_time': '15-45s',
                'description': 'Lista de contraseñas de Metasploit'
            }
        ]
        
        # Nivel 3: Medianos (30s - 3min)
        medium_lists = [
            {
                'name': 'SecLists Top 10000',
                'path': '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-10000.txt',
                'size': 'medium',
                'priority': 5,
                'estimated_time': '30s-2m',
                'description': 'Top 10000 contraseñas'
            }
        ]
        
        # Nivel 4: Grandes (3-30 min)
        large_lists = [
            {
                'name': 'RockYou Compressed',
                'path': '/usr/share/wordlists/rockyou.txt',
                'size': 'large',
                'priority': 6,
                'estimated_time': '5-30m',
                'description': 'RockYou completo (14+ millones)',
                'requires_confirmation': True
            },
            {
                'name': 'RockYou 75M',
                'path': '/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt',
                'size': 'large',
                'priority': 7,
                'estimated_time': '10-45m',
                'description': 'Base de datos extendida de contraseñas',
                'requires_confirmation': True
            }
        ]
        
        # Nivel 5: Muy grandes (30+ min)
        huge_lists = [
            {
                'name': 'Mega Wordlist',
                'path': '/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz',
                'size': 'huge',
                'priority': 8,
                'estimated_time': '30m-2h',
                'description': 'Base de datos masiva (requiere descompresión)',
                'requires_confirmation': True
            }
        ]
        
        # Combinar todas las listas
        all_lists = tiny_lists + small_lists + medium_lists + large_lists + huge_lists
        
        # Filtrar solo las que existen
        existing_lists = []
        for wl in all_lists:
            if os.path.exists(wl['path']):
                # Verificar que no esté vacío
                try:
                    with open(wl['path'], 'r') as f:
                        if f.readline().strip():
                            existing_lists.append(wl)
                except:
                    continue
        
        return existing_lists
    
    def check_wordlist_integrity(self, wordlist_path: str) -> Dict:
        """Verifica la integridad de una wordlist"""
        integrity = {
            'exists': False,
            'readable': False,
            'non_empty': False,
            'line_count': 0,
            'file_size': 0,
            'encoding': 'utf-8',
            'errors': []
        }
        
        if not os.path.exists(wordlist_path):
            integrity['errors'].append("Archivo no existe")
            return integrity
        
        integrity['exists'] = True
        integrity['file_size'] = os.path.getsize(wordlist_path)
        
        try:
            # Intentar leer con diferentes encodings
            encodings = ['utf-8', 'latin-1', 'cp1252']
            
            for encoding in encodings:
                try:
                    with open(wordlist_path, 'r', encoding=encoding) as f:
                        lines = f.readlines()
                        line_count = len(lines)
                        
                        if line_count > 0:
                            integrity['readable'] = True
                            integrity['non_empty'] = True
                            integrity['line_count'] = line_count
                            integrity['encoding'] = encoding
                            break
                            
                except UnicodeDecodeError:
                    continue
                except Exception as e:
                    integrity['errors'].append(f"Error leyendo con {encoding}: {str(e)}")
                    continue
            
            if not integrity['readable']:
                integrity['errors'].append("No se pudo leer el archivo con ninguna encoding")
                
        except Exception as e:
            integrity['errors'].append(f"Error general: {str(e)}")
        
        return integrity
    
    def estimate_attack_time(self, wordlist_path: str, tool: str = 'aircrack') -> Dict:
        """Estima el tiempo de ataque con una wordlist"""
        import subprocess
        
        time_estimation = {
            'wordlist_path': wordlist_path,
            'tool': tool,
            'line_count': 0,
            'estimated_seconds': 0,
            'estimated_time_formatted': '',
            'difficulty': 'unknown'
        }
        
        # Obtener información de la wordlist
        integrity = self.check_wordlist_integrity(wordlist_path)
        
        if not integrity['readable']:
            time_estimation['error'] = "No se puede leer la wordlist"
            return time_estimation
        
        line_count = integrity['line_count']
        time_estimation['line_count'] = line_count
        
        # Velocidades típicas (passwords por segundo)
        speeds = {
            'aircrack-ng': {
                'cpu_typical': 5000,  # ~5000 passwords/segundo
                'cpu_fast': 15000,    # ~15000 passwords/segundo
                'gpu_estimated': 100000  # Si se usa con GPU
            },
            'hashcat': {
                'cpu_typical': 20000,
                'cpu_fast': 50000,
                'gpu_rtx3080': 500000,
                'gpu_rtx4090': 1000000
            }
        }
        
        # Calcular tiempo estimado
        if tool in speeds:
            # Usar velocidad típica de CPU
            speed = speeds[tool].get('cpu_typical', 10000)
            estimated_seconds = line_count / speed
            time_estimation['estimated_seconds'] = estimated_seconds
            time_estimation['estimated_time_formatted'] = self._format_time(estimated_seconds)
            

            # Clasificar dificultad
            if estimated_seconds < 10:
                time_estimation['difficulty'] = 'muy_fácil'
            elif estimated_seconds < 60:
                time_estimation['difficulty'] = 'fácil'
            elif estimated_seconds < 300:
                time_estimation['difficulty'] = 'medio'
            elif estimated_seconds < 1800:
                time_estimation['difficulty'] = 'difícil'
            else:
                time_estimation['difficulty'] = 'muy_difícil'
        
        return time_estimation
    
    def _format_time(self, seconds: float) -> str:
        """Formatea tiempo en segundos a formato legible"""
        if seconds < 1:
            return f"{seconds*1000:.0f}ms"
        elif seconds < 60:
            return f"{seconds:.1f}s"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.1f}m"
        else:
            hours = seconds / 3600
            return f"{hours:.1f}h"
    
    def get_wordlist_recommendations(self, available_time: str = 'medium') -> List[Dict]:
        """Recomienda wordlists basadas en tiempo disponible"""
        all_wordlists = self.get_progressive_wordlists()
        recommendations = []
        
        time_limits = {
            'quick': 30,      # 30 segundos máximo
            'short': 300,     # 5 minutos máximo  
            'medium': 1800,   # 30 minutos máximo
            'long': 3600,     # 1 hora máximo
            'unlimited': 999999  # Sin límite
        }
        
        max_time = time_limits.get(available_time, 1800)
        
        for wl in all_wordlists:
            # Estimar tiempo de la wordlist
            time_est = self.estimate_attack_time(wl['path'])
            
            if time_est['estimated_seconds'] <= max_time:
                recommendations.append({
                    'wordlist': wl,
                    'time_estimation': time_est,
                    'recommended': True
                })
            elif wl['size'] in ['tiny', 'small']:
                # Siempre recomendar wordlists pequeñas
                recommendations.append({
                    'wordlist': wl,
                    'time_estimation': time_est,
                    'recommended': True,
                    'note': 'Wordlist pequeña, siempre recomendada'
                })
        
        return recommendations
    
    def create_custom_wordlist(self, patterns: List[str], output_path: str) -> bool:
        """Crea una wordlist personalizada desde una lista de patrones"""
        try:
            with open(output_path, 'w') as f:
                for pattern in patterns:
                    # Limpiar y validar patrón
                    clean_pattern = pattern.strip()
                    if 8 <= len(clean_pattern) <= 63:  # Longitud WPA válida
                        f.write(f"{clean_pattern}\n")
            
            print(f"[INFO] Wordlist personalizada creada: {output_path}")
            return True
            
        except Exception as e:
            print(f"[ERROR] Error creando wordlist personalizada: {str(e)}")
            return False
    

    def get_available_wordlists(self) -> List[Dict]:
        """Retorna wordlists disponibles en el sistema"""
        return self.get_progressive_wordlists()
    
    def get_essential_wordlists(self) -> List[str]:
        """Retorna las wordlists esenciales que siempre deberían estar disponibles"""
        essential = [
            '/usr/share/wordlists/fasttrack.txt',
            '/usr/share/wordlists/dirb/common.txt',
            '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt'
        ]
        
        return [wl for wl in essential if os.path.exists(wl)]
