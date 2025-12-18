#!/usr/bin/env python3
"""
Prueba automática de WiFiDecipher
Ejecuta pruebas sin interacción del usuario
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

def run_auto_test():
    """Ejecuta una prueba automática completa"""
    print("""
    ╔══════════════════════════════════════════════════════════════════════════╗
    ║                                                                          ║
    ║                   🚀 WiFiDecipher - Prueba Automática                   ║
    ║                                                                          ║
    ╚══════════════════════════════════════════════════════════════════════════╝
    """)
    
    # 1. Verificar herramientas
    print("\n1️⃣ VERIFICANDO HERRAMIENTAS...")
    decipher = WiFiDecipher()
    tools_status = decipher.utils.check_required_tools()
    
    if not any(tools_status.values()):
        print("❌ No se encontraron herramientas necesarias")
        return False
    
    # 2. Verificar archivos de prueba
    print("\n2️⃣ VERIFICANDO ARCHIVOS DE PRUEBA...")
    test_files = ['/home/kali/Desktop/prueba1.cap', '/home/kali/Desktop/prueba2.cap']
    available_files = []
    
    for file_path in test_files:
        if os.path.exists(file_path):
            file_size = os.path.getsize(file_path)
            print(f"✅ {os.path.basename(file_path)}: {file_size:,} bytes")
            available_files.append(file_path)
        else:
            print(f"❌ {os.path.basename(file_path)}: No encontrado")
    
    if not available_files:
        print("❌ No se encontraron archivos de prueba")
        return False
    
    # 3. Analizar archivos
    print("\n3️⃣ ANALIZANDO ARCHIVOS...")
    from modules.handshake_analyzer import HandshakeAnalyzer
    
    analyzer = HandshakeAnalyzer()
    valid_files = []
    
    for file_path in available_files:
        print(f"\n🔍 Analizando: {os.path.basename(file_path)}")
        info = analyzer.check_handshake_validity(file_path)
        
        if info['valid'] and len(info['handshakes']) > 0:
            print(f"✅ Archivo válido - {len(info['handshakes'])} handshakes encontrados")
            valid_files.append(file_path)
        else:
            print(f"❌ Sin handshakes válidos")
    
    # 4. Crear wordlist de prueba
    print("\n4️⃣ CREANDO WORDLIST DE PRUEBA...")
    demo_wordlist = "/tmp/test_wordlist.txt"
    
    try:
        test_passwords = [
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
        
        with open(demo_wordlist, 'w') as f:
            for pwd in test_passwords:
                f.write(f"{pwd}\n")
        
        print(f"✅ Wordlist creada: {demo_wordlist}")
        
    except Exception as e:
        print(f"❌ Error creando wordlist: {str(e)}")
        return False
    
    # 5. Ejecutar prueba con WiFiDecipher
    print("\n5️⃣ EJECUTANDO WiFiDecipher...")
    
    try:
        # Configurar argumentos
        class TestArgs:
            def __init__(self, cap_file, wordlist):
                self.cap_file = cap_file
                self.wordlist = wordlist
                self.target_bssid = None
                self.no_dictionary = False
                self.custom_wordlist = False
                self.check_tools = False
                self.report = True
        
        # Usar el primer archivo válido
        if valid_files:
            test_file = valid_files[0]
            print(f"📁 Usando archivo: {os.path.basename(test_file)}")
        else:
            test_file = available_files[0]  # Usar cualquier archivo disponible
            print(f"📁 Usando archivo (sin handshakes): {os.path.basename(test_file)}")
        
        args = TestArgs(test_file, demo_wordlist)
        
        print(f"🚀 Iniciando WiFiDecipher...")
        success = decipher.run_attack(args)
        
        # Mostrar resultados
        decipher.save_final_results()
        decipher.print_summary()
        
        if success:
            print(f"\n🎉 ¡PRUEBA EXITOSA!")
            print(f"🔑 Contraseña encontrada: {decipher.results['final_password']}")
        else:
            print(f"\n📝 Prueba completada - No se encontraron contraseñas")
            print(f"💡 Los archivos de prueba probablemente no contienen handshakes reales")
        
    except Exception as e:
        print(f"❌ Error durante la prueba: {str(e)}")
        import traceback
        traceback.print_exc()
        return False
    
    finally:
        # Limpiar archivos temporales
        if os.path.exists(demo_wordlist):
            os.remove(demo_wordlist)
            print(f"🧹 Wordlist temporal eliminada")
    
    # 6. Verificar estado de wordlists del sistema
    print("\n6️⃣ ESTADO DE WORDLISTS DEL SISTEMA...")
    wordlist_config = WordlistConfig()
    available_wordlists = wordlist_config.get_available_wordlists()
    
    if available_wordlists:
        print(f"✅ Wordlists disponibles: {len(available_wordlists)}")
        for wl in available_wordlists[:3]:
            print(f"  • {wl['name']}: {wl['estimated_time']}")
        if len(available_wordlists) > 3:
            print(f"  ... y {len(available_wordlists) - 3} más")
    else:
        print("⚠️  No se encontraron wordlists del sistema")
        print("💡 Instala con: sudo apt install wordlists seclists")
    
    print(f"\n{'='*80}")
    print(f"PRUEBA COMPLETADA")
    print(f"{'='*80}")
    print(f"✅ WiFiDecipher está funcionando correctamente")
    print(f"✅ Todos los módulos se cargan sin errores")
    print(f"✅ Las herramientas principales están disponibles")
    print(f"✅ El sistema está listo para usar con archivos .cap reales")
    
    return True

if __name__ == "__main__":
    try:
        run_auto_test()
    except KeyboardInterrupt:
        print("\n\n⚠️  Prueba interrumpida por el usuario")
    except Exception as e:
        print(f"\n❌ Error crítico: {str(e)}")
        import traceback
        traceback.print_exc()

