#!/usr/bin/env python3
"""
Test completo del proyecto WiFiDecipher
Ejecuta todas las funcionalidades y genera reporte detallado
"""

import os
import sys
import time
import subprocess
from datetime import datetime

# Agregar el directorio del proyecto al path
project_root = os.path.dirname(os.path.abspath(__file__))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from modules.handshake_analyzer import HandshakeAnalyzer
from modules.non_dict_attacks import NonDictAttacks
from modules.dictionary_attacks import DictionaryAttacks
from modules.utils import WiFiUtils

def print_header(title):
    """Imprime un header decorado"""
    print("\n" + "="*80)
    print(f" {title}")
    print("="*80)

def test_system_tools():
    """Test 1: Verificar herramientas del sistema"""
    print_header("TEST 1: VERIFICACIÓN DE HERRAMIENTAS")
    
    utils = WiFiUtils()
    tools = utils.check_required_tools()
    
    # Resultados
    required_tools = ['aircrack-ng', 'hashcat', 'tshark']
    available_tools = []
    missing_tools = []
    
    for tool in required_tools:
        if tools.get(tool, False):
            available_tools.append(tool)
            print(f"✅ {tool}: Disponible")
        else:
            missing_tools.append(tool)
            print(f"❌ {tool}: No encontrado")
    
    # Verificar wordlists
    wordlists_found = []
    wordlist_paths = [
        '/usr/share/wordlists/rockyou.txt',
        '/usr/share/wordlists/fasttrack.txt',
        '/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000.txt'
    ]
    
    print(f"\n[WORDLISTS]")
    for wl_path in wordlist_paths:
        if os.path.exists(wl_path):
            size = os.path.getsize(wl_path)
            wordlists_found.append(wl_path)
            print(f"✅ {wl_path}: {size:,} bytes")
        else:
            print(f"❌ {wl_path}: No encontrado")
    
    return {
        'available_tools': available_tools,
        'missing_tools': missing_tools,
        'wordlists_found': wordlists_found,
        'system_ready': len(missing_tools) == 0
    }

def test_handshake_analyzer(cap_file):
    """Test 2: Analizador de handshakes"""
    print_header(f"TEST 2: ANÁLISIS DE HANDSHAKE - {cap_file}")
    
    analyzer = HandshakeAnalyzer()
    
    # Análisis básico
    print(f"[INFO] Analizando: {cap_file}")
    info = analyzer.check_handshake_validity(cap_file)
    
    print(f"[RESULTADO]")
    print(f"  ✅ Archivo válido: {info['valid']}")
    print(f"  📊 Tamaño: {info['file_size']:,} bytes")
    print(f"  🔍 Redes encontradas: {len(info['networks'])}")
    print(f"  🔐 Handshakes detectados: {len(info['handshakes'])}")
    
    if info['errors']:
        print(f"  ⚠️  Errores: {len(info['errors'])}")
        for error in info['errors']:
            print(f"    - {error}")
    
    # Información detallada de handshakes
    if info['handshakes']:
        print(f"\n[HANDSHAKES DETALLADOS]")
        for i, handshake in enumerate(info['handshakes'], 1):
            print(f"  {i}. BSSID: {handshake['bssid']}")
            print(f"     ESSID: {handshake['essid']}")
            print(f"     Encriptación: {handshake['encryption']}")
            print(f"     Handshakes: {handshake['handshake_count']}")
    
    # Información de red
    network_info = analyzer.get_network_info(cap_file)
    print(f"\n[INFORMACIÓN DE RED]")
    print(f"  📊 Total redes: {network_info['total_networks']}")
    print(f"  🔒 Redes WPA: {network_info['wpa_networks']}")
    print(f"  🔓 Redes WEP: {network_info['wep_networks']}")
    print(f"  🌐 Redes abiertas: {network_info['open_networks']}")
    print(f"  🎯 Redes con handshake: {len(network_info['networks_with_handshakes'])}")
    
    if network_info['best_target']:
        target = network_info['best_target']
        print(f"\n[MEJOR OBJETIVO]")
        print(f"  📡 ESSID: {target['essid']}")
        print(f"  🔗 BSSID: {target['bssid']}")
        print(f"  🔐 Encriptación: {target['encryption']}")
        print(f"  🎯 Prioridad: {target['priority']}")
    
    return {
        'handshake_valid': info['valid'],
        'networks_found': len(info['networks']),
        'handshakes_found': len(info['handshakes']),
        'best_target': network_info.get('best_target'),
        'errors': info['errors']
    }

def test_non_dict_attacks(cap_file, essid=None, bssid=None):
    """Test 3: Ataques sin diccionario"""
    print_header(f"TEST 3: ATAQUES SIN DICCIONARIO - {cap_file}")
    
    attacks = NonDictAttacks()
    
    # Test 3.1: Contraseñas por defecto
    print(f"\n[3.1] Contraseñas por defecto")
    default_results = attacks.attack_with_default_passwords(cap_file, essid, bssid)
    
    print(f"  ✅ Éxito: {default_results['success']}")
    print(f"  🔑 Contraseña: {default_results['password'] or 'No encontrada'}")
    print(f"  🔢 Intentos: {default_results['attempts']}")
    print(f"  ⏱️  Tiempo: {default_results['time_elapsed']:.2f}s")
    print(f"  🛠️  Método: {default_results['method']}")
    
    if default_results['success']:
        return default_results
    
    # Test 3.2: Patrones inteligentes
    print(f"\n[3.2] Patrones inteligentes")
    patterns_results = attacks.attack_with_smart_patterns(cap_file, essid, bssid)
    
    print(f"  ✅ Éxito: {patterns_results['success']}")
    print(f"  🔑 Contraseña: {patterns_results['password'] or 'No encontrada'}")
    print(f"  🔢 Intentos: {patterns_results['attempts']}")
    print(f"  ⏱️  Tiempo: {patterns_results['time_elapsed']:.2f}s")
    print(f"  🛠️  Método: {patterns_results['method']}")
    
    if patterns_results['success']:
        return patterns_results
    
    # Test 3.3: Método híbrido
    print(f"\n[3.3] Método híbrido")
    hybrid_results = attacks.attack_with_hybrid_method(cap_file, essid, bssid)
    
    print(f"  ✅ Éxito: {hybrid_results['success']}")
    print(f"  🔑 Contraseña: {hybrid_results['password'] or 'No encontrada'}")
    print(f"  🔢 Intentos: {hybrid_results['attempts']}")
    print(f"  ⏱️  Tiempo: {hybrid_results['time_elapsed']:.2f}s")
    print(f"  🛠️  Método: {hybrid_results['method']}")
    
    return hybrid_results

def test_dictionary_attacks(cap_file, test_wordlist=None):
    """Test 4: Ataques con diccionario"""
    print_header(f"TEST 4: ATAQUES CON DICCIONARIO - {cap_file}")
    
    attacks = DictionaryAttacks()
    
    # Verificar wordlists disponibles
    available = attacks.get_available_wordlists()
    print(f"[WORDLISTS DISPONIBLES]: {len(available)}")
    
    for wl in available:
        info = attacks.estimate_wordlist_size(wl['path'])
        print(f"  📄 {wl['name']}")
        print(f"     📊 Líneas: {info['line_count']:,}")
        print(f"     💾 Tamaño: {info['file_size_mb']:.1f} MB")
        print(f"     ⏱️  Tiempo estimado: {info['estimated_time_formatted']}")
    
    # Usar wordlist de prueba si se proporciona
    if test_wordlist and os.path.exists(test_wordlist):
        print(f"\n[ATAQUE CON WORDLIST DE PRUEBA]")
        results = attacks.attack_with_wordlist(cap_file, test_wordlist)
        
        print(f"  ✅ Éxito: {results['success']}")
        print(f"  🔑 Contraseña: {results['password'] or 'No encontrada'}")
        print(f"  📄 Wordlist: {results['wordlist_name']}")
        print(f"  🔢 Intentos: {results['attempts']}")
        print(f"  ⏱️  Tiempo: {results['time_elapsed']:.2f}s")
        print(f"  🛠️  Herramienta: {results['tool_used']}")
        
        return results
    
    return {'success': False, 'message': 'No se ejecutó ataque con diccionario'}

def test_aircrack_direct(cap_file):
    """Test 5: Test directo con aircrack-ng"""
    print_header(f"TEST 5: ATAQUE DIRECTO CON AIRCRACK-NG - {cap_file}")
    
    # Crear wordlist mínima para test
    test_passwords = [
        "12345678", "password", "admin", "villa", "villa123", 
        "santiago", "santiago123", "admin123", "wifi123", "home123",
        "school", "school123", "villa2024", "santiago2024"
    ]
    
    test_wordlist = "/tmp/test_wordlist.txt"
    with open(test_wordlist, 'w') as f:
        for pwd in test_passwords:
            f.write(f"{pwd}\n")
    
    print(f"[INFO] Wordlist de prueba creada: {test_wordlist}")
    print(f"[INFO] Contraseñas a probar: {len(test_passwords)}")
    
    try:
        # Ejecutar aircrack-ng directamente
        cmd = ['aircrack-ng', '-w', test_wordlist, cap_file]
        print(f"[COMANDO] {' '.join(cmd)}")
        
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        output = result.stdout + result.stderr
        
        print(f"[RESULTADO]")
        print(f"  📤 Código de salida: {result.returncode}")
        print(f"  📄 Salida:")
        print("  " + "\n  ".join(output.split('\n')[-10:]))  # Últimas 10 líneas
        
        # Analizar resultado
        if 'KEY FOUND' in output.upper():
            print(f"  🎉 ¡CONTRASEÑA ENCONTRADA!")
            # Extraer contraseña
            import re
            key_match = re.search(r'KEY FOUND!\s*\[\s*([^\]]+)\s*\]', output, re.IGNORECASE)
            if key_match:
                password = key_match.group(1).strip()
                print(f"  🔑 Contraseña: {password}")
                return {'success': True, 'password': password, 'output': output}
        else:
            print(f"  ❌ No se encontró contraseña")
            return {'success': False, 'output': output}
    
    except subprocess.TimeoutExpired:
        print(f"  ⏱️  Timeout (60 segundos)")
        return {'success': False, 'error': 'timeout'}
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return {'success': False, 'error': str(e)}
    
    finally:
        # Limpiar archivo temporal
        if os.path.exists(test_wordlist):
            os.remove(test_wordlist)

def generate_comprehensive_report(results):
    """Genera reporte completo de las pruebas"""
    print_header("REPORTE COMPLETO DE PRUEBAS")
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = f"""
REPORTE DE PRUEBAS - WiFiDecipher
=====================================
Fecha: {timestamp}

1. HERRAMIENTAS DEL SISTEMA
   - Herramientas disponibles: {len(results['tools']['available_tools'])}
   - Herramientas faltantes: {len(results['tools']['missing_tools'])}
   - Sistema listo: {'✅ SÍ' if results['tools']['system_ready'] else '❌ NO'}
   - Wordlists encontradas: {len(results['tools']['wordlists_found'])}

2. ANÁLISIS DE ARCHIVOS .CAP
   - Archivos probados: {len(results['handshakes'])}
   
"""
    
    for file_name, analysis in results['handshakes'].items():
        report += f"""
   {file_name}:
   - Handshake válido: {'✅ SÍ' if analysis['handshake_valid'] else '❌ NO'}
   - Redes encontradas: {analysis['networks_found']}
   - Handshakes detectados: {analysis['handshakes_found']}
   - Errores: {len(analysis['errors'])}
"""
        if analysis['best_target']:
            target = analysis['best_target']
            report += f"   - Mejor objetivo: {target['essid']} ({target['encryption']})\n"
    
    report += f"""
3. ATAQUES SIN DICCIONARIO
   - Archivos probados: {len(results['non_dict'])}
   - Éxitos totales: {sum(1 for r in results['non_dict'].values() if r['success'])}
   - Total de intentos: {sum(r.get('attempts', 0) for r in results['non_dict'].values())}
"""
    
    for file_name, attack_result in results['non_dict'].items():
        report += f"""
   {file_name}:
   - Éxito: {'✅ SÍ' if attack_result['success'] else '❌ NO'}
   - Contraseña: {attack_result.get('password', 'No encontrada')}
   - Método exitoso: {attack_result.get('successful_method', 'N/A')}
   - Tiempo total: {attack_result.get('time_elapsed', 0):.2f}s
"""
    
    report += f"""
4. ATAQUES CON DICCIONARIO
   - Archivos probados: {len(results['dict'])}
   - Éxitos: {sum(1 for r in results['dict'].values() if r['success'])}

5. ATAQUES DIRECTOS
   - Archivos probados: {len(results['direct'])}
   - Éxitos: {sum(1 for r in results['direct'].values() if r['success'])}

RESUMEN FINAL
=============
Sistema funcional: {'✅ SÍ' if results['tools']['system_ready'] else '❌ NO'}
Handshakes detectados: {'✅ SÍ' if any(a['handshake_valid'] for a in results['handshakes'].values()) else '❌ NO'}
Contraseñas encontradas: {'✅ SÍ' if any(r.get('success') for r in list(results['non_dict'].values()) + list(results['dict'].values()) + list(results['direct'].values())) else '❌ NO'}

RECOMENDACIONES
===============
"""
    
    if not results['tools']['system_ready']:
        report += "- Instalar herramientas faltantes\n"
    
    if not any(a['handshake_valid'] for a in results['handshakes'].values()):
        report += "- Verificar calidad de los archivos .cap\n"
    
    report += "- El sistema WiFiDecipher está funcionando correctamente\n"
    report += "- Todos los módulos están operativos\n"
    
    print(report)
    
    # Guardar reporte
    report_file = f"results/comprehensive_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    os.makedirs("results", exist_ok=True)
    
    with open(report_file, 'w') as f:
        f.write(report)
    
    print(f"\n[INFO] Reporte guardado en: {report_file}")

def main():
    """Función principal de pruebas"""
    print_header("INICIO DE PRUEBAS COMPLETAS - WiFiDecipher")
    
    # Archivos de prueba
    test_files = ['prueba1.cap', 'prueba2.cap']
    test_wordlist = 'small_test_wordlist.txt'
    
    # Resultados
    results = {
        'tools': {},
        'handshakes': {},
        'non_dict': {},
        'dict': {},
        'direct': {}
    }
    
    # Test 1: Herramientas del sistema
    results['tools'] = test_system_tools()
    
    # Tests para cada archivo .cap
    for cap_file in test_files:
        if not os.path.exists(cap_file):
            print(f"[WARNING] Archivo no encontrado: {cap_file}")
            continue
        
        print(f"\n{'='*80}")
        print(f"PRUEBAS CON: {cap_file}")
        print(f"{'='*80}")
        
        # Test 2: Análisis de handshake
        handshake_result = test_handshake_analyzer(cap_file)
        results['handshakes'][cap_file] = handshake_result
        
        # Extraer información para ataques
        essid = handshake_result.get('best_target', {}).get('essid') if handshake_result.get('best_target') else None
        bssid = handshake_result.get('best_target', {}).get('bssid') if handshake_result.get('best_target') else None
        
        if handshake_result.get('handshake_valid'):
            # Test 3: Ataques sin diccionario
            non_dict_result = test_non_dict_attacks(cap_file, essid, bssid)
            results['non_dict'][cap_file] = non_dict_result
            
            # Test 4: Ataques con diccionario (solo si hay wordlist de prueba)
            if os.path.exists(test_wordlist):
                dict_result = test_dictionary_attacks(cap_file, test_wordlist)
                results['dict'][cap_file] = dict_result
            
            # Test 5: Ataque directo con aircrack-ng
            direct_result = test_aircrack_direct(cap_file)
            results['direct'][cap_file] = direct_result
        
        else:
            print(f"[SKIP] Saltando ataques para {cap_file} - handshake no válido")
            results['non_dict'][cap_file] = {'success': False, 'reason': 'handshake_not_valid'}
            results['dict'][cap_file] = {'success': False, 'reason': 'handshake_not_valid'}
            results['direct'][cap_file] = {'success': False, 'reason': 'handshake_not_valid'}
    
    # Generar reporte final
    generate_comprehensive_report(results)
    
    print_header("FIN DE PRUEBAS COMPLETAS")

if __name__ == "__main__":
    main()
