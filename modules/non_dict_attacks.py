"""
Ataques sin diccionario para WiFi
Implementa ataques heurísticos y de contraseñas por defecto
"""


import subprocess
import tempfile
import os
import sys
from typing import List, Dict, Optional


# Agregar el directorio del proyecto al path para imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from config.default_passwords import ALL_DEFAULT_PASSWORDS, generate_password_variations, DEFAULT_WIFI_PASSWORDS
except ImportError as e:
    print(f"[WARNING] Error importando contraseñas por defecto: {e}")
    ALL_DEFAULT_PASSWORDS = []
    DEFAULT_WIFI_PASSWORDS = []
    generate_password_variations = lambda essid, bssid: []

from config.patterns import PatternGenerator

class NonDictAttacks:
    """Clase para ataques sin diccionario"""
    
    def __init__(self):
        self.pattern_generator = PatternGenerator()
        self.tools = {
            'aircrack': '/usr/bin/aircrack-ng',
            'hashcat': '/usr/bin/hashcat',
            'cowpatty': '/usr/bin/cowpatty'
        }
    
    def attack_with_default_passwords(self, cap_file: str, essid: str = None, bssid: str = None) -> Dict:
        """
        Realiza ataque usando contraseñas por defecto
        """
        results = {
            'success': False,
            'password': None,
            'attempts': 0,
            'method': 'default_passwords',
            'time_elapsed': 0
        }
        
        import time
        start_time = time.time()
        
        print(f"[*] Iniciando ataque con contraseñas por defecto...")
        print(f"[+] Total de contraseñas a probar: {len(ALL_DEFAULT_PASSWORDS)}")
        
        # Agregar variaciones específicas del ESSID/BSSID
        additional_passwords = []
        if essid:
            additional_passwords.extend(generate_password_variations(essid, bssid))
        
        all_passwords = list(set(ALL_DEFAULT_PASSWORDS + additional_passwords))
        results['attempts'] = len(all_passwords)
        
        # Crear archivo temporal con las contraseñas
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
            temp_wordlist = temp_file.name
            for pwd in all_passwords:
                temp_file.write(f"{pwd}\n")
        
        try:
            # Probar con aircrack-ng
            if self._try_aircrack(cap_file, temp_wordlist, results):
                return results
            
            # Si falla, probar con hashcat
            if self._try_hashcat(cap_file, temp_wordlist, results):
                return results
                
        except Exception as e:
            print(f"[!] Error durante el ataque: {str(e)}")
        finally:
            # Limpiar archivo temporal
            if os.path.exists(temp_wordlist):
                os.remove(temp_wordlist)
        
        results['time_elapsed'] = time.time() - start_time
        return results
    
    def attack_with_smart_patterns(self, cap_file: str, essid: str = None, bssid: str = None) -> Dict:
        """
        Realiza ataque usando patrones inteligentes generados
        """
        results = {
            'success': False,
            'password': None,
            'attempts': 0,
            'method': 'smart_patterns',
            'time_elapsed': 0
        }
        
        import time
        start_time = time.time()
        
        print(f"[*] Iniciando ataque con patrones inteligentes...")
        
        # Generar patrones inteligentes
        smart_patterns = self.pattern_generator.generate_common_attack_patterns(essid, bssid)
        results['attempts'] = len(smart_patterns)
        
        print(f"[+] Patrones generados: {len(smart_patterns)}")
        
        if len(smart_patterns) > 500:  # Limitar para evitar ataques muy largos
            print(f"[!] Demasiados patrones ({len(smart_patterns)}), limitando a 500...")
            smart_patterns = smart_patterns[:500]
        
        # Crear archivo temporal
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
            temp_wordlist = temp_file.name
            for pattern in smart_patterns:
                temp_file.write(f"{pattern}\n")
        
        try:
            # Probar con aircrack-ng
            if self._try_aircrack(cap_file, temp_wordlist, results):
                return results
            
            # Si falla, probar con hashcat
            if self._try_hashcat(cap_file, temp_wordlist, results):
                return results
                
        except Exception as e:
            print(f"[!] Error durante el ataque: {str(e)}")
        finally:
            # Limpiar archivo temporal
            if os.path.exists(temp_wordlist):
                os.remove(temp_wordlist)
        
        results['time_elapsed'] = time.time() - start_time
        return results
    
    def attack_with_hybrid_method(self, cap_file: str, essid: str = None, bssid: str = None) -> Dict:
        """
        Método híbrido: combina contraseñas por defecto + patrones inteligentes
        """
        results = {
            'success': False,
            'password': None,
            'attempts': 0,
            'method': 'hybrid_no_dict',
            'time_elapsed': 0
        }
        
        import time
        start_time = time.time()
        
        print(f"[*] Iniciando ataque híbrido (contraseñas por defecto + patrones)...")
        
        # Combinar todas las estrategias
        hybrid_passwords = list(ALL_DEFAULT_PASSWORDS)
        
        # Agregar variaciones del ESSID/BSSID
        if essid:
            hybrid_passwords.extend(generate_password_variations(essid, bssid))
        
        # Agregar patrones inteligentes
        smart_patterns = self.pattern_generator.generate_common_attack_patterns(essid, bssid)
        hybrid_passwords.extend(smart_patterns)
        
        # Eliminar duplicados y limpiar
        hybrid_passwords = list(set([pwd for pwd in hybrid_passwords if 8 <= len(pwd) <= 63]))
        results['attempts'] = len(hybrid_passwords)
        
        print(f"[+] Total de candidatos únicos: {len(hybrid_passwords)}")
        
        if len(hybrid_passwords) > 1000:  # Limitar para mantener tiempo razonable
            print(f"[!] Demasiados candidatos ({len(hybrid_passwords)}), limitando a 1000...")
            hybrid_passwords = hybrid_passwords[:1000]
        
        # Crear archivo temporal
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
            temp_wordlist = temp_file.name
            for pwd in hybrid_passwords:
                temp_file.write(f"{pwd}\n")
        
        try:
            # Probar con aircrack-ng
            if self._try_aircrack(cap_file, temp_wordlist, results):
                return results
            
            # Si falla, probar con hashcat
            if self._try_hashcat(cap_file, temp_wordlist, results):
                return results
                
        except Exception as e:
            print(f"[!] Error durante el ataque: {str(e)}")
        finally:
            # Limpiar archivo temporal
            if os.path.exists(temp_wordlist):
                os.remove(temp_wordlist)
        
        results['time_elapsed'] = time.time() - start_time
        return results
    
    def _try_aircrack(self, cap_file: str, wordlist: str, results: Dict) -> bool:
        """
        Intenta crackear usando aircrack-ng
        """
        if not os.path.exists(self.tools['aircrack']):
            print(f"[!] aircrack-ng no disponible")
            return False
        
        try:
            print(f"[*] Probando con aircrack-ng...")
            
            # Comando aircrack-ng con timeout para evitar bloqueos
            cmd = ['aircrack-ng', '-w', wordlist, cap_file]
            
            # Ejecutar con timeout corto para evitar que se quede colgado
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=60  # 60 segundos máximo
            )
            
            output = result.stdout + result.stderr
            
            # Analizar resultado
            if self._validate_aircrack_success(output):
                password = self._extract_password_from_aircrack(output)
                if password:
                    results['success'] = True
                    results['password'] = password
                    print(f"[+] ¡Contraseña encontrada con aircrack-ng: {password}!")
                    return True
            
            print(f"[-] No se encontró contraseña con aircrack-ng")
            return False
            
        except subprocess.TimeoutExpired:
            print(f"[!] Timeout con aircrack-ng (60 segundos)")
            return False
        except Exception as e:
            print(f"[!] Error con aircrack-ng: {str(e)}")
            return False
    
    def _try_hashcat(self, cap_file: str, wordlist: str, results: Dict) -> bool:
        """
        Intenta crackear usando hashcat (requiere conversión a HCCAPX)
        """
        if not os.path.exists(self.tools['hashcat']):
            print(f"[!] hashcat no disponible")
            return False
        
        try:
            print(f"[*] Probando con hashcat...")
            
            # Primero convertir .cap a .hccapx
            hccapx_file = self._convert_cap_to_hccapx(cap_file)
            if not hccapx_file:
                print(f"[!] No se pudo convertir a HCCAPX")
                return False
            
            try:
                # Ejecutar hashcat
                cmd = ['hashcat', '-m', '2500', '-a', '0', hccapx_file, wordlist, '--quiet']
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=120  # 2 minutos máximo
                )
                
                # Verificar si se crackeó
                show_cmd = ['hashcat', '-m', '2500', '--show', hccapx_file, '--quiet']
                show_result = subprocess.run(show_cmd, capture_output=True, text=True)
                
                if show_result.stdout.strip() and not show_result.stdout.startswith('No hashes'):
                    password = self._extract_password_from_hashcat(show_result.stdout)
                    if password:
                        results['success'] = True
                        results['password'] = password
                        print(f"[+] ¡Contraseña encontrada con hashcat: {password}!")
                        return True
                
                print(f"[-] No se encontró contraseña con hashcat")
                return False
                
            finally:
                # Limpiar archivo HCCAPX temporal
                if os.path.exists(hccapx_file):
                    os.remove(hccapx_file)
                    
        except subprocess.TimeoutExpired:
            print(f"[!] Timeout con hashcat (2 minutos)")
            return False
        except Exception as e:
            print(f"[!] Error con hashcat: {str(e)}")
            return False
    
    def _convert_cap_to_hccapx(self, cap_file: str) -> Optional[str]:
        """
        Convierte archivo .cap a .hccapx para hashcat
        """
        hccapx_file = cap_file.replace('.cap', '.hccapx').replace('.pcap', '.hccapx')
        
        # Buscar herramienta de conversión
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
            print(f"[!] No se encontró herramienta de conversión HCCAPX")
            return None
        
        try:
            cmd = [converter, cap_file, hccapx_file]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and os.path.exists(hccapx_file) and os.path.getsize(hccapx_file) > 0:
                return hccapx_file
            else:
                print(f"[!] Error en conversión: {result.stderr}")
                return None
                
        except Exception as e:
            print(f"[!] Error convirtiendo a HCCAPX: {str(e)}")
            return None
    
    def _validate_aircrack_success(self, output: str) -> bool:
        """
        Valida si aircrack-ng encontró una contraseña real (evita falsos positivos)
        """
        # No debe contener "KEY NOT FOUND"
        if 'KEY NOT FOUND' in output.upper():
            return False
        
        # No debe ser solo información de debugging
        if 'MASTER KEY' in output.upper() and '00 00 00 00' in output:
            return False
        
        # Buscar patrón KEY FOUND! con contraseña válida
        key_found_pattern = r'KEY FOUND!\s*\[\s*([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};:\'",.<>\/?]{6,63})\s*\]'
        import re
        match = re.search(key_found_pattern, output, re.IGNORECASE)
        
        if match:
            password = match.group(1).strip()
            # Validar que no sea información de debugging
            if (password and 
                len(password) >= 6 and len(password) <= 63 and
                not all(c in '0123456789abcdefABCDEF ' for c in password) and  # No solo hex
                not password.startswith('00 ') and  # No comienza con ceros
                not 'MASTER KEY' in password.upper()):
                return True
        
        return False
    
    def _extract_password_from_aircrack(self, output: str) -> Optional[str]:
        """Extrae la contraseña del output de aircrack-ng"""
        import re
        
        key_found_pattern = r'KEY FOUND!\s*\[\s*([a-zA-Z0-9!@#$%^&*()_+\-=\[\]{};:\'",.<>\/?]{6,63})\s*\]'
        match = re.search(key_found_pattern, output, re.IGNORECASE)
        
        if match:
            return match.group(1).strip()
        
        return None
    
    def _extract_password_from_hashcat(self, output: str) -> Optional[str]:
        """Extrae la contraseña del output de hashcat"""
        lines = output.strip().split('\n')
        
        for line in lines:
            if ':' in line and not line.startswith('No hashes'):
                parts = line.split(':')
                if len(parts) >= 2:
                    password = parts[-1].strip()
                    if password and len(password) >= 6:
                        return password
        
        return None
    
    def run_comprehensive_no_dict_attack(self, cap_file: str, essid: str = None, bssid: str = None) -> Dict:
        """
        Ejecuta todos los ataques sin diccionario en orden de eficiencia
        """
        print(f"\n{'='*60}")
        print(f"INICIANDO ATAQUES SIN DICCIONARIO")
        print(f"Archivo: {cap_file}")
        if essid:
            print(f"ESSID: {essid}")
        if bssid:
            print(f"BSSID: {bssid}")
        print(f"{'='*60}\n")
        
        results = {
            'final_success': False,
            'password': None,
            'successful_method': None,
            'attempts_summary': [],
            'total_time': 0
        }
        
        import time
        overall_start = time.time()
        
        # Fase 1: Contraseñas por defecto (más rápidas)
        print(f"{'[FASE 1]':<20} Contraseñas por defecto")
        default_results = self.attack_with_default_passwords(cap_file, essid, bssid)
        results['attempts_summary'].append(default_results)
        
        if default_results['success']:
            results['final_success'] = True
            results['password'] = default_results['password']
            results['successful_method'] = 'Contraseñas por defecto'
            print(f"\n[¡ÉXITO!] Contraseña encontrada: {default_results['password']}")
            return results
        
        # Fase 2: Patrones inteligentes
        print(f"\n{'[FASE 2]':<20} Patrones inteligentes")
        patterns_results = self.attack_with_smart_patterns(cap_file, essid, bssid)
        results['attempts_summary'].append(patterns_results)
        
        if patterns_results['success']:
            results['final_success'] = True
            results['password'] = patterns_results['password']
            results['successful_method'] = 'Patrones inteligentes'
            print(f"\n[¡ÉXITO!] Contraseña encontrada: {patterns_results['password']}")
            return results
        
        # Fase 3: Método híbrido
        print(f"\n{'[FASE 3]':<20} Método híbrido")
        hybrid_results = self.attack_with_hybrid_method(cap_file, essid, bssid)
        results['attempts_summary'].append(hybrid_results)
        
        if hybrid_results['success']:
            results['final_success'] = True
            results['password'] = hybrid_results['password']
            results['successful_method'] = 'Método híbrido'
            print(f"\n[¡ÉXITO!] Contraseña encontrada: {hybrid_results['password']}")
            return results
        
        results['total_time'] = time.time() - overall_start
        print(f"\n[FINAL] Todos los ataques sin diccionario fallaron")
        print(f"[INFO] Tiempo total: {results['total_time']:.2f} segundos")
        print(f"[RECOMENDACIÓN] Proceder con ataques de diccionario")
        
        return results
