#!/usr/bin/env python3
"""
WiFiDecipher - Desencriptador WiFi Avanzado
Script principal que integra todos los módulos

Autor: WiFiDecipher Team
Versión: 1.0.0
Licencia: MIT

Uso:
    python3 WiFiDecipher.py captura.cap
    python3 WiFiDecipher.py captura.cap --wordlist /path/to/wordlist.txt
    python3 WiFiDecipher.py captura.cap --no-dictionary
    python3 WiFiDecipher.py captura.cap --target-bssid XX:XX:XX:XX:XX:XX
"""

import os
import sys
import argparse
import time
from pathlib import Path

# Agregar el directorio del proyecto al path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Importar módulos locales
from modules.handshake_analyzer import HandshakeAnalyzer
from modules.non_dict_attacks import NonDictAttacks
from modules.dictionary_attacks import DictionaryAttacks
from modules.pattern_generator import PatternGenerator
from modules.utils import WiFiUtils
from config.wordlists import WordlistConfig

# Colores para terminal
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'

def print_banner():
    """Muestra el banner de WiFiDecipher"""
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║    {Colors.YELLOW}██╗   ██╗ █████╗ ███╗   ██╗    ███████╗███████╗████████╗██╗   ██╗██████╗  {Colors.CYAN}║
║    {Colors.YELLOW}╚██╗ ██╔╝██╔══██╗████╗  ██║    ██╔════╝██╔════╝╚══██╔══╝██║   ██║██╔══██╗ {Colors.CYAN}║
║     {Colors.YELLOW}╚████╔╝ ███████║██╔██╗ ██║    ███████╗█████╗     ██║   ██║   ██║██████╔╝ {Colors.CYAN}║
║      {Colors.YELLOW}╚██╔╝  ██╔══██║██║╚██╗██║    ╚════██║██╔══╝     ██║   ██║   ██║██╔═══╝  {Colors.CYAN}║
║       {Colors.YELLOW}██║   ██║  ██║██║ ╚████║    ███████║███████╗   ██║   ╚██████╔╝██║      {Colors.CYAN}║
║       {Colors.YELLOW}╚═╝   ╚═╝  ╚═╝╚═╝  ╚═══╝    ╚══════╝╚══════╝   ╚═╝    ╚═════╝ ╚═╝      {Colors.CYAN}║
║                                                                      ║
║                     {Colors.GREEN}DESENCRIPTADOR WIFI AVANZADO{Colors.CYAN}                     ║
║                                                                      ║
║    {Colors.YELLOW}🔓 Sin Diccionario Primero  →  📚 Con Diccionario Segundo{Colors.CYAN}    ║
║                                                                      ║
║    {Colors.GREEN}Especializado en WPA/WPA2/WPA3 | Optimizado para Kali Linux{Colors.CYAN}    ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝{Colors.END}

{Colors.BLUE}[+] Características Principales:{Colors.END}
    • {Colors.GREEN}Ataques sin diccionario{Colors.END} (contraseñas por defecto + patrones inteligentes)
    • {Colors.GREEN}Ataques con diccionario progresivo{Colors.END} (pequeño → mediano → grande)
    • {Colors.GREEN}Análisis inteligente de handshakes{Colors.END} (ESSID/BSSID)
    • {Colors.GREEN}Múltiples herramientas integradas{Colors.END} (aircrack-ng, hashcat, john)
    • {Colors.GREEN}Validación anti-falsos-positivos{Colors.END} (resultados verificados)
    • {Colors.GREEN}Reportes detallados{Colors.END} (logs completos de intentos)

{Colors.BLUE}[+] Estrategia de Ataque:{Colors.END}
    {Colors.CYAN}1. Contraseñas por defecto más comunes{Colors.END}
    {Colors.CYAN}2. Patrones basados en ESSID/BSSID{Colors.END}
    {Colors.CYAN}3. Patrones inteligentes (fechas, números, etc.){Colors.END}
    {Colors.CYAN}4. Diccionarios pequeños (top 1000 contraseñas){Colors.END}
    {Colors.CYAN}5. Diccionarios medianos (top 10000 contraseñas){Colors.END}
    {Colors.CYAN}6. Diccionarios grandes (rockyou.txt completo){Colors.END}

{Colors.BLUE}[+] Herramientas Soportadas:{Colors.END}
    • {Colors.YELLOW}Aircrack-ng{Colors.END} - Para archivos .cap/.pcap
    • {Colors.YELLOW}HashCat{Colors.END} - Para rendimiento optimizado con GPU
    • {Colors.YELLOW}John the Ripper{Colors.END} - Como alternativa robusta
"""
    print(banner)

class WiFiDecipher:
    """Clase principal de WiFiDecipher"""
    
    def __init__(self):
        self.utils = WiFiUtils()
        self.handshake_analyzer = HandshakeAnalyzer()
        self.non_dict_attacks = NonDictAttacks()
        self.dictionary_attacks = DictionaryAttacks()
        self.wordlist_config = WordlistConfig()
        
        self.results = {
            'target_file': '',
            'target_bssid': '',
            'target_essid': '',
            'encryption_type': '',
            'handshake_valid': False,
            'attack_results': {},
            'final_password': None,
            'successful_method': None,
            'total_attempts': 0,
            'total_time': 0,
            'success': False
        }
    
    def validate_arguments(self, args):
        """Valida los argumentos de línea de comandos"""
        errors = []
        
        # Verificar que el archivo existe
        if not os.path.exists(args.cap_file):
            errors.append(f"Archivo no encontrado: {args.cap_file}")
        
        # Verificar que es un archivo .cap/.pcap válido
        if not args.cap_file.lower().endswith(('.cap', '.pcap', '.pcapng')):
            errors.append("El archivo debe tener extensión .cap, .pcap o .pcapng")
        
        # Verificar BSSID si se especifica
        if args.target_bssid:
            bssid_pattern = r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$'
            import re
            if not re.match(bssid_pattern, args.target_bssid):
                errors.append("BSSID debe tener formato XX:XX:XX:XX:XX:XX")
        
        # Verificar wordlist si se especifica
        if args.wordlist and not os.path.exists(args.wordlist):
            errors.append(f"Wordlist no encontrada: {args.wordlist}")
        
        return errors
    
    def analyze_target(self, cap_file, target_bssid=None):
        """Analiza el archivo objetivo y extrae información clave"""
        print(f"\n{Colors.BLUE}[ANÁLISIS]{Colors.END} Analizando archivo objetivo...")
        
        # Análisis básico del archivo
        file_info = self.utils.get_file_info(cap_file)
        print(f"[INFO] Archivo: {file_info['filepath']}")
        print(f"[INFO] Tamaño: {file_info['size_mb']:.2f} MB")
        
        # Análisis del handshake
        if target_bssid:
            print(f"[INFO] BSSID objetivo: {target_bssid}")
            target_info = self.handshake_analyzer.verify_target_network(cap_file, target_bssid)
        else:
            print(f"[INFO] Analizando todas las redes en el archivo...")
            network_info = self.handshake_analyzer.get_network_info(cap_file)
            
            if network_info['best_target']:
                target_bssid = network_info['best_target']['bssid']
                target_essid = network_info['best_target']['essid']
                target_info = {
                    'valid': network_info['best_target']['handshake_count'] > 0,
                    'essid': target_essid,
                    'encryption': network_info['best_target']['encryption'],
                    'handshake_count': network_info['best_target']['handshake_count']
                }
                print(f"[INFO] Red seleccionada: {target_essid} ({target_bssid})")
            else:
                target_info = {'valid': False, 'essid': '', 'encryption': 'Unknown', 'handshake_count': 0}
        
        # Actualizar resultados
        self.results['target_file'] = cap_file
        self.results['target_bssid'] = target_bssid or ''
        self.results['target_essid'] = target_info.get('essid', '')
        self.results['encryption_type'] = target_info.get('encryption', 'Unknown')
        self.results['handshake_valid'] = target_info.get('valid', False)
        
        # Verificar validez del handshake
        if not target_info.get('valid'):
            print(f"\n{Colors.RED}[ERROR]{Colors.END} No se encontró handshake válido")
            print(f"[RECOMENDACIÓN] Verifica que el archivo contenga handshakes WPA/WPA2/WPA3")
            return False
        
        print(f"[INFO] ESSID: {target_info.get('essid', 'Unknown')}")
        print(f"[INFO] Encriptación: {target_info.get('encryption', 'Unknown')}")
        print(f"[INFO] Handshakes: {target_info.get('handshake_count', 0)}")
        
        return True
    
    def run_non_dictionary_attacks(self, cap_file, essid=None, bssid=None):
        """Ejecuta todos los ataques sin diccionario"""
        print(f"\n{Colors.CYAN}{'='*80}{Colors.END}")
        print(f"{Colors.CYAN}INICIANDO ATAQUES SIN DICCIONARIO{Colors.END}")
        print(f"{Colors.CYAN}{'='*80}{Colors.END}")
        
        try:
            # Ejecutar ataques sin diccionario
            attack_results = self.non_dict_attacks.run_comprehensive_no_dict_attack(
                cap_file, essid, bssid
            )
            
            self.results['attack_results']['non_dictionary'] = attack_results
            
            if attack_results['final_success']:
                self.results['success'] = True
                self.results['final_password'] = attack_results['password']
                self.results['successful_method'] = attack_results['successful_method']
                self.results['total_attempts'] = sum(
                    r.get('attempts', 0) for r in attack_results['attempts_summary']
                )
                return True
            
            print(f"\n{Colors.YELLOW}[INFO]{Colors.END} Todos los ataques sin diccionario fallaron")
            return False
            
        except Exception as e:
            print(f"\n{Colors.RED}[ERROR]{Colors.END} Error en ataques sin diccionario: {str(e)}")
            return False
    
    def run_dictionary_attacks(self, cap_file, custom_wordlist=None):
        """Ejecuta ataques con diccionario"""
        print(f"\n{Colors.CYAN}{'='*80}{Colors.END}")
        print(f"{Colors.CYAN}INICIANDO ATAQUES CON DICCIONARIO{Colors.END}")
        print(f"{Colors.CYAN}{'='*80}{Colors.END}")
        
        try:
            # Usar wordlist personalizada si se proporciona
            if custom_wordlist:
                print(f"[INFO] Usando wordlist personalizada: {custom_wordlist}")
                attack_results = self.dictionary_attacks.attack_with_wordlist(
                    cap_file, custom_wordlist
                )
                self.results['attack_results']['dictionary'] = attack_results
                
                if attack_results['success']:
                    self.results['success'] = True
                    self.results['final_password'] = attack_results['password']
                    self.results['successful_method'] = f"Wordlist personalizada: {attack_results['wordlist_name']}"
                    self.results['total_attempts'] = attack_results.get('attempts', 0)
                    return True
            else:
                # Ataque progresivo con múltiples wordlists
                attack_results = self.dictionary_attacks.progressive_dictionary_attack(
                    cap_file
                )
                self.results['attack_results']['dictionary_progressive'] = attack_results
                
                if attack_results['final_success']:
                    self.results['success'] = True
                    self.results['final_password'] = attack_results['password']
                    self.results['successful_method'] = f"Wordlist: {attack_results['successful_wordlist']}"
                    self.results['total_attempts'] = attack_results.get('total_attempts', 0)
                    return True
            
            print(f"\n{Colors.YELLOW}[INFO]{Colors.END} Todos los ataques con diccionario fallaron")
            return False
            
        except Exception as e:
            print(f"\n{Colors.RED}[ERROR]{Colors.END} Error en ataques con diccionario: {str(e)}")
            return False
    
    def generate_custom_wordlist(self, essid=None, bssid=None):
        """Genera una wordlist personalizada"""
        print(f"\n{Colors.BLUE}[GENERACIÓN]{Colors.END} Creando wordlist personalizada...")
        
        try:
            custom_wordlist = self.dictionary_attacks.generate_custom_wordlist(
                essid=essid,
                bssid=bssid,
                target_info={
                    'essid': essid,
                    'bssid': bssid,
                    'encryption': self.results['encryption_type']
                }
            )
            
            return custom_wordlist
            
        except Exception as e:
            print(f"{Colors.RED}[ERROR]{Colors.END} Error generando wordlist personalizada: {str(e)}")
            return None
    
    def save_final_results(self):
        """Guarda los resultados finales"""
        self.results['total_time'] = time.time() - getattr(self, 'start_time', time.time())
        
        # Crear resumen de resultados
        summary = f"""
{'='*80}
RESULTADOS FINALES - WiFiDecipher
{'='*80}

Archivo objetivo: {self.results['target_file']}
BSSID: {self.results['target_bssid']}
ESSID: {self.results['target_essid']}
Encriptación: {self.results['encryption_type']}
Handshake válido: {self.results['handshake_valid']}

RESULTADO FINAL: {'EXITOSO' if self.results['success'] else 'FALLIDO'}
{'='*50}
"""
        
        if self.results['success']:
            summary += f"""
CONTRASEÑA ENCONTRADA: {self.results['final_password']}
MÉTODO EXITOSO: {self.results['successful_method']}
TOTAL DE INTENTOS: {self.results['total_attempts']:,}
TIEMPO TOTAL: {self.utils.format_time(self.results['total_time'])}
"""
        else:
            summary += f"""
No se pudo desencriptar la red WiFi.

Total de intentos realizados: {self.results.get('total_attempts', 0):,}
Tiempo total: {self.utils.format_time(self.results['total_time'])}

RECOMENDACIONES:
• Verificar calidad del handshake
• Intentar con wordlists más específicas del contexto
• Usar ataques con máscaras (hashcat -a 3)
• Considerar ataques híbridos con reglas
"""
        
        summary += f"\n{'='*80}\n"
        
        # Guardar en archivo
        results_file = self.utils.save_results(self.results)
        
        # También mostrar en pantalla
        print(f"\n{Colors.CYAN}{'='*80}{Colors.END}")
        print(f"{Colors.CYAN}RESUMEN FINAL{Colors.END}")
        print(f"{Colors.CYAN}{'='*80}{Colors.END}")
        print(summary)
        
        return results_file
    
    def run_attack(self, args):
        """Ejecuta el ataque completo"""
        self.start_time = time.time()
        
        print(f"\n{Colors.GREEN}[INICIO]{Colors.END} Iniciando WiFiDecipher...")
        print(f"[INFO] Archivo objetivo: {args.cap_file}")
        if args.target_bssid:
            print(f"[INFO] BSSID objetivo: {args.target_bssid}")
        
        # Verificar herramientas
        tools_status = self.utils.check_required_tools()
        
        if not any(tools_status.values()):
            print(f"\n{Colors.RED}[ERROR]{Colors.END} No se encontraron herramientas necesarias")
            print(f"[INFO] Instala con: sudo apt install aircrack-ng hashcat")
            return False
        
        # Analizar objetivo
        if not self.analyze_target(args.cap_file, args.target_bssid):
            return False
        
        # Determinar estrategia de ataque
        attack_strategy = "full"
        
        if args.no_dictionary:
            attack_strategy = "non_dict_only"
        elif args.wordlist:
            attack_strategy = "custom_dict_only"
        
        print(f"\n{Colors.BLUE}[ESTRATEGIA]{Colors.END} Estrategia seleccionada: {attack_strategy}")
        
        # Ejecutar ataques sin diccionario (siempre primero)
        if attack_strategy in ["full", "non_dict_only"]:
            non_dict_success = self.run_non_dictionary_attacks(
                args.cap_file,
                self.results['target_essid'],
                self.results['target_bssid']
            )
            
            if non_dict_success:
                return True
        
        # Ejecutar ataques con diccionario
        if attack_strategy in ["full", "custom_dict_only"]:
            # Generar wordlist personalizada si es necesario
            custom_wordlist = None
            if args.custom_wordlist:
                custom_wordlist = self.generate_custom_wordlist(
                    self.results['target_essid'],
                    self.results['target_bssid']
                )
            
            dict_success = self.run_dictionary_attacks(
                args.cap_file,
                args.wordlist or custom_wordlist
            )
            
            if dict_success:
                return True
        
        # Si llegamos aquí, todos los ataques fallaron
        print(f"\n{Colors.YELLOW}[FINAL]{Colors.END} Todos los métodos de ataque fallaron")
        return False
    
    def print_summary(self):
        """Muestra un resumen final"""
        print(f"\n{Colors.CYAN}{'='*80}{Colors.END}")
        print(f"{Colors.CYAN}RESUMEN DE WiFiDecipher{Colors.END}")
        print(f"{Colors.CYAN}{'='*80}{Colors.END}")
        
        print(f"Archivo: {self.results['target_file']}")
        print(f"ESSID: {self.results['target_essid']}")
        print(f"Encriptación: {self.results['encryption_type']}")
        print(f"Resultado: {Colors.GREEN + 'EXITOSO' if self.results['success'] else Colors.RED + 'FALLIDO' + Colors.END}")
        
        if self.results['success']:
            print(f"\n{Colors.GREEN}CONTRASEÑA: {self.results['final_password']}{Colors.END}")
            print(f"Método: {self.results['successful_method']}")
            print(f"Intentos: {self.results['total_attempts']:,}")
        else:
            print(f"\n{Colors.YELLOW}No se pudo desencriptar la red WiFi{Colors.END}")
            print(f"Intentos: {self.results.get('total_attempts', 0):,}")
        
        print(f"Tiempo: {self.utils.format_time(self.results['total_time'])}")

def main():
    """Función principal"""
    parser = argparse.ArgumentParser(
        description="WiFiDecipher - Desencriptador WiFi Avanzado",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:

  # Ataque completo (sin diccionario + con diccionario)
  python3 WiFiDecipher.py captura.cap
  
  # Solo ataques sin diccionario
  python3 WiFiDecipher.py captura.cap --no-dictionary
  
  # Con wordlist específica
  python3 WiFiDecipher.py captura.cap --wordlist /usr/share/wordlists/rockyou.txt
  
  # Objetivo específico (BSSID)
  python3 WiFiDecipher.py captura.cap --target-bssid AA:BB:CC:DD:EE:FF
  
  # Generar wordlist personalizada
  python3 WiFiDecipher.py captura.cap --custom-wordlist
  
  # Verificar herramientas instaladas
  python3 WiFiDecipher.py --check-tools

Archivos de entrada soportados: .cap, .pcap, .pcapng
"""
    )
    
    parser.add_argument('cap_file', nargs='?', help='Archivo de captura WiFi (.cap, .pcap, .pcapng)')
    parser.add_argument('-w', '--wordlist', help='Wordlist específica para usar')
    parser.add_argument('--target-bssid', help='BSSID específico de la red objetivo')
    parser.add_argument('--no-dictionary', action='store_true', help='Solo ataques sin diccionario')
    parser.add_argument('--custom-wordlist', action='store_true', help='Generar y usar wordlist personalizada')
    parser.add_argument('--check-tools', action='store_true', help='Solo verificar herramientas instaladas')
    parser.add_argument('--report', action='store_true', help='Generar reporte detallado')
    
    args = parser.parse_args()
    
    # Mostrar banner
    print_banner()
    
    # Crear instancia principal
    decipher = WiFiDecipher()
    
    # Solo verificar herramientas si se solicita
    if args.check_tools:
        decipher.utils.check_required_tools()
        return
    
    # Verificar que se proporcionó archivo
    if not args.cap_file:
        parser.print_help()
        return
    
    # Validar argumentos
    errors = decipher.validate_arguments(args)
    if errors:
        print(f"\n{Colors.RED}[ERROR]{Colors.END} Errores de validación:")
        for error in errors:
            print(f"  • {error}")
        return
    
    try:
        # Ejecutar ataque
        success = decipher.run_attack(args)
        
        # Guardar resultados
        results_file = decipher.save_final_results()
        
        # Mostrar resumen
        decipher.print_summary()
        
        if success:
            print(f"\n{Colors.GREEN}[✓] WiFiDecipher completó exitosamente{Colors.END}")
            print(f"[INFO] Resultados guardados en: {results_file}")
        else:
            print(f"\n{Colors.YELLOW}[!] WiFiDecipher no pudo desencriptar la red{Colors.END}")
            print(f"[INFO] Revisa el reporte para más detalles: {results_file}")
            
    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}[INFO]{Colors.END} Ataque interrumpido por el usuario")
        decipher.utils.cleanup_temp_files()
    except Exception as e:
        print(f"\n{Colors.RED}[ERROR]{Colors.END} Error inesperado: {str(e)}")
        import traceback
        traceback.print_exc()
    finally:
        # Limpiar archivos temporales
        decipher.utils.cleanup_temp_files()

if __name__ == "__main__":
    main()
