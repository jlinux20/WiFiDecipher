#!/usr/bin/env python3
"""
Script de prueba para WiFiDecipher
Realiza pruebas automáticas con los archivos de captura disponibles
"""

import os
import sys
import subprocess
from pathlib import Path

# Agregar el directorio del proyecto al path
project_root = os.path.dirname(os.path.abspath(__file__))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from WiFiDecipher import WiFiDecipher
from config.wordlists import WordlistConfig

def check_test_files():
    """Verifica que los archivos de prueba estén disponibles"""
    print("\n" + "="*80)
    print("VERIFICACIÓN DE ARCHIVOS DE PRUEBA")
    print("="*80)
    
    test_files = ['/home/kali/Desktop/prueba1.cap', '/home/kali/Desktop/prueba2.cap']
    available_files = []
    
    for file_path in test_files:
        if os.path.exists(file_path):
            file_size = os.path.getsize(file_path)
            print(f"✅ {os.path.basename(file_path)}: {file_size:,} bytes")
            available_files.append(file_path)
        else:
            print(f"❌ {os.path.basename(file_path)}: No encontrado")
    
    return available_files

def analyze_test_files(available_files):
    """Analiza los archivos de prueba disponibles"""
    print("\n" + "="*80)
    print("ANÁLISIS DE ARCHIVOS DE CAPTURA")
    print("="*80)
    
    from modules.handshake_analyzer import HandshakeAnalyzer
    
    analyzer = HandshakeAnalyzer()
    analysis_results = []
    
    for file_path in available_files:
        print(f"\n🔍 Analizando: {os.path.basename(file_path)}")
        print("-" * 60)
        
        # Análisis básico del archivo
        info = analyzer.check_handshake_validity(file_path)
        
        if info['valid']:
            print(f"✅ Archivo válido con {len(info['networks'])} redes")
            print(f"📊 Handshakes encontrados: {len(info['handshakes'])}")
            
            # Mostrar redes encontradas
            for i, handshake in enumerate(info['handshakes'][:3], 1):  # Solo las primeras 3
                print(f"  {i}. {handshake['essid']} ({handshake['bssid']}) - {handshake['encryption']}")
                print(f"     Handshakes: {handshake['handshake_count']}")
            
            if len(info['handshakes']) > 3:
                print(f"     ... y {len(info['handshakes']) - 3} redes más")
                
            analysis_results.append({
                'file': file_path,
                'valid': True,
                'networks': len(info['networks']),
                'handshakes': len(info['handshakes'])
            })
        else:
            print(f"❌ No se encontraron handshakes válidos")
            print(f"💡 Errores: {', '.join(info['errors'][:2])}")  # Solo primeros 2 errores
            
            analysis_results.append({
                'file': file_path,
                'valid': False,
                'error': info['errors'][0] if info['errors'] else "Sin handshakes"
            })
    
    return analysis_results

def run_wifi_test(file_path, test_name="Prueba"):
    """Ejecuta una prueba específica de WiFiDecipher"""
    print(f"\n{'='*80}")
    print(f"EJECUTANDO {test_name}")
    print(f"Archivo: {os.path.basename(file_path)}")
    print(f"{'='*80}")
    
    # Crear instancia de WiFiDecipher
    decipher = WiFiDecipher()
    
    # Configurar argumentos de prueba
    class TestArgs:
        def __init__(self):
            self.cap_file = file_path
            self.wordlist = None
            self.target_bssid = None
            self.no_dictionary = False
            self.custom_wordlist = False
            self.check_tools = False
            self.report = False
    
    args = TestArgs()
    
    try:
        # Solo ejecutar ataques sin diccionario para pruebas rápidas
        args.no_dictionary = True
        
        print(f"[INFO] Ejecutando solo ataques sin diccionario...")
        success = decipher.run_attack(args)
        
        if success:
            print(f"\n🎉 ¡ÉXITO! Contraseña encontrada: {decipher.results['final_password']}")
            print(f"🔑 Método exitoso: {decipher.results['successful_method']}")
            return True, decipher.results
        else:
            print(f"\n📝 No se encontró contraseña en ataques sin diccionario")
            print(f"💡 Recomendación: Probar con diccionarios")
            return False, decipher.results
            
    except Exception as e:
        print(f"\n❌ Error durante la prueba: {str(e)}")
        return False, None

def run_demo_attack():
    """Ejecuta una demostración completa del sistema"""
    print(f"\n{'='*80}")
    print("DEMOSTRACIÓN COMPLETA DE WiFiDecipher")
    print(f"{'='*80}")
    
    # Verificar archivos de prueba
    available_files = check_test_files()
    
    if not available_files:
        print("❌ No se encontraron archivos de prueba")
        print("💡 Coloca archivos .cap en el escritorio para probar")
        return
    
    # Analizar archivos
    analysis_results = analyze_test_files(available_files)
    
    # Filtrar archivos válidos
    valid_files = [r for r in analysis_results if r['valid']]
    
    if not valid_files:
        print("\n❌ No hay archivos con handshakes válidos para probar")
        print("💡 Los archivos de prueba no contienen datos de handshakes WPA/WPA2")
        return
    
    print(f"\n📁 Archivos válidos para prueba: {len(valid_files)}")
    
    # Ejecutar prueba con el primer archivo válido
    test_file = valid_files[0]['file']
    
    # Crear una wordlist pequeña para demostración
    print(f"\n🔧 Preparando wordlist de demostración...")
    demo_wordlist = create_demo_wordlist()
    
    if demo_wordlist:
        print(f"✅ Wordlist de demostración creada: {demo_wordlist}")
        
        # Ejecutar prueba con wordlist
        decipher = WiFiDecipher()
        
        class TestArgs:
            def __init__(self):
                self.cap_file = test_file
                self.wordlist = demo_wordlist
                self.target_bssid = None
                self.no_dictionary = False
                self.custom_wordlist = False
                self.check_tools = False
                self.report = True
        
        args = TestArgs()
        
        try:
            print(f"\n🚀 Ejecutando prueba con wordlist personalizada...")
            success = decipher.run_attack(args)
            
            # Mostrar resultados
            decipher.save_final_results()
            
        except Exception as e:
            print(f"\n❌ Error durante la demostración: {str(e)}")
        
        finally:
            # Limpiar wordlist temporal
            if os.path.exists(demo_wordlist):
                os.remove(demo_wordlist)
                print(f"🧹 Wordlist temporal eliminada")
    
    # Ejecutar pruebas rápidas sin diccionario
    print(f"\n⚡ Pruebas rápidas (ataques sin diccionario):")
    
    for i, result in enumerate(valid_files[:2], 1):  # Solo los primeros 2 archivos
        test_name = f"Prueba Rápida {i}"
        success, test_results = run_wifi_test(result['file'], test_name)
        
        if success:
            print(f"🎉 ¡Demostración exitosa!")
            break

def create_demo_wordlist():
    """Crea una wordlist de demostración con contraseñas comunes"""
    try:
        wordlist_path = "/tmp/demo_wifi_wordlist.txt"
        
        # Contraseñas de demostración (no son reales, solo para prueba)
        demo_passwords = [
            "password123",
            "12345678",
            "admin123",
            "wifi123",
            "test123",
            "demo123",
            "sample123",
            "guest123",
            "user123",
            "temp123"
        ]
        
        with open(wordlist_path, 'w') as f:
            for pwd in demo_passwords:
                f.write(f"{pwd}\n")
        
        return wordlist_path
        
    except Exception as e:
        print(f"❌ Error creando wordlist de demostración: {str(e)}")
        return None

def show_wordlist_status():
    """Muestra el estado de las wordlists disponibles"""
    print(f"\n{'='*80}")
    print("ESTADO DE WORDLISTS")
    print(f"{'='*80}")
    
    wordlist_config = WordlistConfig()
    available_wordlists = wordlist_config.get_available_wordlists()
    
    if available_wordlists:
        print(f"✅ Wordlists disponibles: {len(available_wordlists)}")
        
        for wl in available_wordlists[:5]:  # Mostrar solo las primeras 5
            print(f"  • {wl['name']}: {wl['estimated_time']}")
        
        if len(available_wordlists) > 5:
            print(f"  ... y {len(available_wordlists) - 5} más")
            
    else:
        print("❌ No se encontraron wordlists en el sistema")
        print("💡 Instala con: sudo apt install wordlists seclists")

def main():
    """Función principal del script de prueba"""
    print("""
    ╔══════════════════════════════════════════════════════════════════════════╗
    ║                                                                          ║
    ║                    🔧 WiFiDecipher - Script de Prueba                    ║
    ║                                                                          ║
    ║    Verifica el funcionamiento del sistema con archivos de captura       ║
    ║                                                                          ║
    ╚══════════════════════════════════════════════════════════════════════════╝
    """)
    
    # Mostrar opciones
    print("\n🔧 Opciones disponibles:")
    print("  1. Verificar herramientas instaladas")
    print("  2. Analizar archivos de prueba")
    print("  3. Ejecutar demostración completa")
    print("  4. Ver estado de wordlists")
    print("  5. Prueba rápida (ataques sin diccionario)")
    
    while True:
        try:
            choice = input("\n🎯 Selecciona una opción (1-5) o 'q' para salir: ").strip()
            
            if choice.lower() == 'q':
                print("👋 Saliendo...")
                break
            
            if choice == '1':
                print("\n🔧 Verificando herramientas...")
                decipher = WiFiDecipher()
                decipher.utils.check_required_tools()
                
            elif choice == '2':
                available_files = check_test_files()
                if available_files:
                    analyze_test_files(available_files)
                else:
                    print("❌ No hay archivos de prueba disponibles")
                    
            elif choice == '3':
                run_demo_attack()
                
            elif choice == '4':
                show_wordlist_status()
                
            elif choice == '5':
                available_files = check_test_files()
                valid_files = [f for f in available_files if os.path.exists(f)]
                
                if valid_files:
                    run_wifi_test(valid_files[0], "Prueba Rápida")
                else:
                    print("❌ No hay archivos de prueba disponibles")
                    
            else:
                print("❌ Opción inválida. Selecciona 1-5 o 'q' para salir")
                
        except KeyboardInterrupt:
            print("\n\n👋 Prueba interrumpida por el usuario")
            break
        except Exception as e:
            print(f"\n❌ Error: {str(e)}")
            continue

if __name__ == "__main__":
    main()

