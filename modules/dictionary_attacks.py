"""
Ataques con diccionario para WiFi
Implementa ataques progresivos con wordlists de diferentes tamaños
"""

import subprocess
import tempfile
import os
import time
from typing import List, Dict, Optional
from pathlib import Path

class DictionaryAttacks:
    """Clase para ataques con diccionario"""
    
    def __init__(self):
        self.tools = {
            'aircrack': '/usr/bin/aircrack-ng',
            'hashcat': '/usr/bin/hashcat',
            'cowpatty': '/usr/bin/cowpatty'
        }
        
        # Wordlists organizados por tamaño (pequeño -> grande)
        self.progressive_wordlists = [
            # Nivel 1: Muy pequeños (1-5 segundos)
            {
                'name': 'Fasttrack Top 100',
                'path': '/usr/share/wordlists/fasttrack.txt',
                'size': 'tiny',
                'estimated_time': '1-3s',
                'description': 'Contraseñas más comunes'
            },
            {
                'name': 'Dirb Common',
                'path': '/usr/share/wordlists/dirb/common.txt', 
                'size': 'small',
                'estimated_time': '2-5s',
                'description': 'Palabras comunes de directorios web'
            },
            
            # Nivel 2: Pequeños (30s - 2min)
            {
                'name': 'SecLists Top 1000',
                'path': '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt',
                'size': 'small',
                'estimated_time': '5-15s',
                'description': 'Top 1000 contraseñas más usadas'
            },
            {
                'name': 'Metasploit Passwords',
                'path': '/usr/share/wordlists/metasploit/password.lst',
                'size': 'small',
                'estimated_time': '10-30s',
                'description': 'Lista de contraseñas de Metasploit'
            },
            
            # Nivel 3: Medianos (1-5 min)
            {
                'name': 'SecLists Top 10000',
                'path': '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-10000.txt',
                'size': 'medium',
                'estimated_time': '30s-2m',
                'description': 'Top 10000 contraseñas'
            },
            
            # Nivel 4: Grandes (5-30 min)
            {
                'name': 'RockYou Compressed',
                'path': '/usr/share/wordlists/rockyou.txt',
                'size': 'large',
                'estimated_time': '5-30m',
                'description': 'RockYou completo (14+ millones de contraseñas)',
                'requires_confirmation': True
            },
            
            # Nivel 5: Muy grandes (30+ min)
            {
                'name': 'SecLists Mega',
                'path': '/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt',
                'size': 'huge',
                'estimated_time': '30m-2h',
                'description': 'Base de datos extendida',
                'requires_confirmation': True
            }
        ]
    
    def get_available_wordlists(self) -> List[Dict]:
        """Retorna solo las wordlists que existen en el sistema"""
        available = []
        
        for wl in self.progressive_wordlists:
            if os.path.exists(wl['path']):
                try:
                    # Verificar que el archivo no esté vacío
                    with open(wl['path'], 'r') as f:
                        first_line = f.readline()
                        if first_line.strip():
                            available.append(wl)
                except Exception:
                    continue
        
        return available
    
    def estimate_wordlist_size(self, wordlist_path: str) -> Dict:
        """Estima el tamaño y tiempo de una wordlist"""
        try:
            # Contar líneas
            line_count = 0
            with open(wordlist_path, 'r', encoding='latin-1') as f:
                for line in f:
                    line_count += 1
            
            # Estimar tiempo basado en líneas y tamaño de archivo
            file_size = os.path.getsize(wordlist_path)
            
            # Velocidad típica de aircrack-ng: ~1000-10000 passwords/segundo
            # Usar velocidad conservadora: 2000 passwords/segundo
            estimated_seconds = line_count / 2000
            
            # Clasificar por tiempo
            if estimated_seconds < 5:
                time_category = "muy_rápido"
            elif estimated_seconds < 30:
                time_category = "rápido"
            elif estimated_seconds < 300:
                time_category = "medio"
            elif estimated_seconds < 1800:
                time_category = "lento"
            else:
                time_category = "muy_lento"
            
            return {
                'line_count': line_count,
                'file_size_mb': file_size / (1024 * 1024),
                'estimated_seconds': estimated_seconds,
                'estimated_time_formatted': self._format_time(estimated_seconds),
                'time_category': time_category
            }
            
        except Exception as e:
            return {
                'line_count': 0,
                'file_size_mb': 0,
                'estimated_seconds': 0,
                'estimated_time_formatted': 'Desconocido',
                'time_category': 'desconocido',
                'error': str(e)
            }
    
    def _format_time(self, seconds: float) -> str:
        """Formatea tiempo en segundos a formato legible"""
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.1f}m"
        else:
            hours = seconds / 3600
            return f"{hours:.1f}h"
    
    def attack_with_wordlist(self, cap_file: str, wordlist_path: str, progress_callback=None) -> Dict:
        """
        Realiza ataque con una wordlist específica
        """
        results = {
            'success': False,
            'password': None,
            'wordlist_name': os.path.basename(wordlist_path),
            'attempts': 0,
            'time_elapsed': 0,
            'method': 'dictionary',
            'tool_used': None
        }
        
        start_time = time.time()
        
        # Estimar información de la wordlist
        wordlist_info = self.estimate_wordlist_size(wordlist_path)
        results['wordlist_info'] = wordlist_info
        
        print(f"[*] Iniciando ataque con wordlist: {os.path.basename(wordlist_path)}")
        print(f"[+] Estimación: {wordlist_info['line_count']:,} contraseñas ({wordlist_info['estimated_time_formatted']})")
        
        # Probar con aircrack-ng primero
        if self._try_aircrack_with_wordlist(cap_file, wordlist_path, results, progress_callback):
            results['tool_used'] = 'aircrack-ng'
            return results
        
        # Si falla, probar con hashcat
        if self._try_hashcat_with_wordlist(cap_file, wordlist_path, results, progress_callback):
            results['tool_used'] = 'hashcat'
            return results
        
        results['time_elapsed'] = time.time() - start_time
        return results
    
    def _try_aircrack_with_wordlist(self, cap_file: str, wordlist: str, results: Dict, callback=None) -> bool:
        """Intenta crackear con aircrack-ng y wordlist"""
        if not os.path.exists(self.tools['aircrack']):
            return False
        
        try:
            cmd = ['aircrack-ng', '-w', wordlist, cap_file]
            
            # Ejecutar con timeout basado en el tamaño estimado
            wordlist_info = results.get('wordlist_info', {})
            timeout = max(60, min(3600, wordlist_info.get('estimated_seconds', 300) * 2))
            
            print(f"[*] Usando aircrack-ng (timeout: {self._format_time(timeout)})...")
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            
            output = result.stdout + result.stderr
            
            # Validar resultado
            if self._validate_aircrack_success(output):
                password = self._extract_password_from_aircrack(output)
                if password:
                    results['success'] = True
                    results['password'] = password
                    results['attempts'] = wordlist_info.get('line_count', 0)
                    print(f"[+] ¡Contraseña encontrada con aircrack-ng: {password}!")
                    return True
            
            return False
            
        except subprocess.TimeoutExpired:
            print(f"[!] Timeout con aircrack-ng")
            return False
        except Exception as e:
            print(f"[!] Error con aircrack-ng: {str(e)}")
            return False
    
    def _try_hashcat_with_wordlist(self, cap_file: str, wordlist: str, results: Dict, callback=None) -> bool:
        """Intenta crackear con hashcat y wordlist"""
        if not os.path.exists(self.tools['hashcat']):
            return False
        
        try:
            # Convertir a HCCAPX
            hccapx_file = self._convert_cap_to_hccapx(cap_file)
            if not hccapx_file:
                return False
            
            try:
                cmd = ['hashcat', '-m', '2500', '-a', '0', hccapx_file, wordlist, '--quiet']
                
                # Timeout basado en tamaño estimado
                wordlist_info = results.get('wordlist_info', {})
                timeout = max(120, min(7200, wordlist_info.get('estimated_seconds', 600) * 2))
                
                print(f"[*] Usando hashcat (timeout: {self._format_time(timeout)})...")
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout
                )
                
                # Verificar resultado
                show_cmd = ['hashcat', '-m', '2500', '--show', hccapx_file, '--quiet']
                show_result = subprocess.run(show_cmd, capture_output=True, text=True)
                
                if show_result.stdout.strip() and not show_result.stdout.startswith('No hashes'):
                    password = self._extract_password_from_hashcat(show_result.stdout)
                    if password:
                        results['success'] = True
                        results['password'] = password
                        results['attempts'] = wordlist_info.get('line_count', 0)
                        print(f"[+] ¡Contraseña encontrada con hashcat: {password}!")
                        return True
                
                return False
                
            finally:
                if os.path.exists(hccapx_file):
                    os.remove(hccapx_file)
                    
        except subprocess.TimeoutExpired:
            print(f"[!] Timeout con hashcat")
            return False
        except Exception as e:
            print(f"[!] Error con hashcat: {str(e)}")
            return False
    
    def _convert_cap_to_hccapx(self, cap_file: str) -> Optional[str]:
        """Convierte .cap a .hccapx para hashcat"""
        hccapx_file = cap_file.replace('.cap', '.hccapx').replace('.pcap', '.hccapx')
        
        # Buscar conversor
        conversion_tools = [
            '/usr/bin/cap2hccapx',
            '/usr/local/bin/cap2hccapx',
            '/opt/aircrack-ng/bin/cap2hccapx.bin'
        ]
        
        converter = None
        for tool in conversion_tools:
            if os.path.exists(tool):
                converter = tool
                break
        
        if not converter:
            return None
        
        try:
            cmd = [converter, cap_file, hccapx_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and os.path.exists(hccapx_file) and os.path.getsize(hccapx_file) > 0:
                return hccapx_file
            else:
                return None
                
        except Exception:
            return None
    
    def _validate_aircrack_success(self, output: str) -> bool:
        """Valida éxito de aircrack-ng evitando falsos positivos"""
        if 'KEY NOT FOUND' in output.upper():
            return False
        
        if 'MASTER KEY' in output.upper() and '00 00 00 00' in output:
            return False
        
        import re
        key_found_pattern = r'KEY FOUND!\s*\[\s*([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};:\'",.<>\/?]{6,63})\s*\]'
        match = re.search(key_found_pattern, output, re.IGNORECASE)
        
        if match:
            password = match.group(1).strip()
            if (password and 
                len(password) >= 6 and len(password) <= 63 and
                not all(c in '0123456789abcdefABCDEF ' for c in password) and
                not password.startswith('00 ') and
                not 'MASTER KEY' in password.upper()):
                return True
        
        return False
    
    def _extract_password_from_aircrack(self, output: str) -> Optional[str]:
        """Extrae contraseña del output de aircrack-ng"""
        import re
        key_found_pattern = r'KEY FOUND!\s*\[\s*([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};:\'",.<>\/?]{6,63})\s*\]'
        match = re.search(key_found_pattern, output, re.IGNORECASE)
        
        if match:
            return match.group(1).strip()
        
        return None
    
    def _extract_password_from_hashcat(self, output: str) -> Optional[str]:
        """Extrae contraseña del output de hashcat"""
        lines = output.strip().split('\n')
        
        for line in lines:
            if ':' in line and not line.startswith('No hashes'):
                parts = line.split(':')
                if len(parts) >= 2:
                    password = parts[-1].strip()
                    if password and len(password) >= 6:
                        return password
        
        return None
    
    def progressive_dictionary_attack(self, cap_file: str, user_confirmation_callback=None) -> Dict:
        """
        Ejecuta ataque progresivo con diccionarios
        """
        print(f"\n{'='*60}")
        print(f"INICIANDO ATAQUES CON DICCIONARIO (PROGRESIVO)")
        print(f"Archivo: {cap_file}")
        print(f"{'='*60}\n")
        
        results = {
            'final_success': False,
            'password': None,
            'successful_wordlist': None,
            'wordlists_tried': [],
            'total_attempts': 0,
            'total_time': 0
        }
        
        overall_start = time.time()
        
        # Obtener wordlists disponibles
        available_wordlists = self.get_available_wordlists()
        
        if not available_wordlists:
            print(f"[ERROR] No se encontraron wordlists en el sistema")
            print(f"[INFO] Instala wordlists con: sudo apt install wordlists seclists")
            return results
        
        print(f"[INFO] Wordlists disponibles: {len(available_wordlists)}")
        
        for i, wordlist in enumerate(available_wordlists, 1):
            wordlist_path = wordlist['path']
            wordlist_name = wordlist['name']
            
            print(f"\n{'='*50}")
            print(f"[{i}/{len(available_wordlists)}] WORDLIST: {wordlist_name}")
            print(f"Archivo: {wordlist_path}")
            print(f"Descripción: {wordlist['description']}")
            
            # Verificar si requiere confirmación
            if wordlist.get('requires_confirmation', False):
                print(f"\n{'-'*50}")
                print(f"[!] WORDLIST GRANDE DETECTADA")
                print(f"[!] Esta wordlist puede tomar mucho tiempo")
                
                if user_confirmation_callback:
                    if not user_confirmation_callback(wordlist):
                        print(f"[INFO] Omitiendo wordlist grande por solicitud del usuario")
                        continue
                else:
                    response = input(f"¿Desea continuar con esta wordlist grande? (s/n/saltar): ").lower()
                    if response == 'n':
                        print(f"[INFO] Ataque cancelado por el usuario")
                        break
                    elif response == 'saltar':
                        print(f"[INFO] Saltando wordlist grande...")
                        continue
            
            # Ejecutar ataque con esta wordlist
            wordlist_results = self.attack_with_wordlist(cap_file, wordlist_path)
            results['wordlists_tried'].append(wordlist_results)
            results['total_attempts'] += wordlist_results.get('attempts', 0)
            
            if wordlist_results['success']:
                results['final_success'] = True
                results['password'] = wordlist_results['password']
                results['successful_wordlist'] = wordlist_name
                print(f"\n{'='*60}")
                print(f"[¡ÉXITO TOTAL!] Contraseña encontrada: {results['password']}")
                print(f"Wordlist exitosa: {wordlist_name}")
                print(f"Total intentos: {results['total_attempts']:,}")
                print(f"{'='*60}")
                break
            
            print(f"[-] No encontrada con {wordlist_name}")
        
        results['total_time'] = time.time() - overall_start
        
        if not results['final_success']:
            print(f"\n[FINAL] Todos los diccionarios probados sin éxito")
            print(f"[INFO] Total intentos: {results['total_attempts']:,}")
            print(f"[INFO] Tiempo total: {self._format_time(results['total_time'])}")
            print(f"[RECOMENDACIÓN] Considera usar:")
            print(f"  • Ataques con máscaras (hashcat -a 3)")
            print(f"  • Diccionarios más específicos del contexto")
            print(f"  • Ataques híbridos con reglas")
        
        return results
    
    def generate_custom_wordlist(self, essid: str = None, bssid: str = None, target_info: Dict = None) -> str:
        """
        Genera una wordlist personalizada basada en información del objetivo
        """
        custom_wordlist = f"/tmp/custom_wordlist_{int(time.time())}.txt"
        
        passwords = []
        

        # Agregar contraseñas comunes
        import sys
        import os
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        if project_root not in sys.path:
            sys.path.insert(0, project_root)
            
        try:
            from config.default_passwords import DEFAULT_WIFI_PASSWORDS
            passwords.extend(DEFAULT_WIFI_PASSWORDS[:50])  # Solo las primeras 50
        except ImportError:
            # Si falla, usar contraseñas por defecto básicas
            passwords.extend([
                "12345678", "password", "admin", "123456789", "qwerty",
                "12345", "123456", "admin123", "password123", "1234567890"
            ])
        
        # Agregar variaciones del ESSID
        if essid:
            try:
                from config.default_passwords import generate_password_variations
                passwords.extend(generate_password_variations(essid, bssid)[:20])
            except ImportError:
                # Variaciones básicas sin función especializada
                passwords.extend([
                    essid,
                    essid + "123",
                    essid + "2024",
                    essid.lower(),
                    essid.upper(),
                    essid + "1",
                    essid + "12",
                    essid + "123"
                ])
        
        # Agregar información contextual
        if target_info:
            # Información de la red
            if 'essid' in target_info:
                essid_info = target_info['essid']
                passwords.extend([
                    essid_info,
                    essid_info + "123",
                    essid_info + "2024",
                    essid_info.lower(),
                    essid_info.upper()
                ])
            
            # Información del fabricante
            if 'manufacturer' in target_info:
                mfg = target_info['manufacturer']
                passwords.extend([
                    mfg,
                    mfg + "123",
                    mfg.lower(),
                    mfg.upper()
                ])
        
        # Agregar patrones numéricos comunes
        numeric_patterns = [
            "12345678", "123456789", "1234567890",
            "11111111", "00000000", "22222222",
            "2023", "2024", "2025",
            "1234", "12345", "123456"
        ]
        passwords.extend(numeric_patterns)
        
        # Eliminar duplicados y limpiar
        unique_passwords = []
        for pwd in passwords:
            if 8 <= len(pwd) <= 63 and pwd not in unique_passwords:
                unique_passwords.append(pwd)
        
        # Guardar en archivo
        with open(custom_wordlist, 'w') as f:
            for pwd in unique_passwords:
                f.write(f"{pwd}\n")
        
        print(f"[INFO] Wordlist personalizada generada: {custom_wordlist}")
        print(f"[INFO] Total contraseñas: {len(unique_passwords)}")
        
        return custom_wordlist
