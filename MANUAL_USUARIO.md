# 🚀 WiFiDecipher - Manual de Usuario

## 📋 Resumen del Proyecto

**WiFiDecipher** es un desencriptador WiFi especializado y optimizado que supera las limitaciones de herramientas genéricas como CryptoBreaker. Diseñado específicamente para ataques WPA/WPA2/WPA3 con una estrategia inteligente de "sin diccionario primero, diccionario después".

## ✨ Características Principales

### 🔓 Estrategia de Ataque Inteligente
1. **Ataques sin diccionario** (PRIMERO)
   - Contraseñas por defecto más comunes
   - Patrones inteligentes basados en ESSID/BSSID
   - Información contextual del entorno
   - Generador de patrones heurísticos

2. **Ataques con diccionario** (SEGUNDO)
   - Wordlists progresivos (pequeño → mediano → grande)
   - 6 wordlists disponibles en el sistema
   - Estimación de tiempo por wordlist
   - Validación anti-falsos-positivos

### 🛠️ Herramientas Integradas
- **Aircrack-ng**: Para archivos .cap/.pcap
- **HashCat**: Para rendimiento optimizado con GPU
- **John the Ripper**: Como alternativa robusta
- **Tshark**: Para análisis de handshakes

### 📊 Análisis Inteligente
- Detección automática de handshakes válidos
- Extracción de información ESSID/BSSID
- Clasificación de tipo de encriptación
- Recomendaciones personalizadas de ataque

## 🎯 Ventajas vs CryptoBreaker

| Característica | CryptoBreaker | WiFiDecipher |
|----------------|---------------|--------------|
| **Especialización** | Genérico | WiFi-only |
| **Estrategia** | Directa a diccionario | Sin diccionario → diccionario |
| **Análisis** | Básico | Inteligente con heurísticas |
| **Herramientas** | Limitadas | Múltiples (aircrack, hashcat, john) |
| **Falsos positivos** | Frecuentes | Validación rigurosa |
| **Reportes** | Simples | Detallados con logs |
| **Patrones** | Estáticos | Generados dinámicamente |
| **Tiempo** | Incontrolado | Estimado por wordlist |

## 🚀 Uso del Sistema

### 1. Uso Básico
```bash
# Análisis y ataque completo
python3 WiFiDecipher.py archivo.cap

# Solo ataques sin diccionario (rápido)
python3 WiFiDecipher.py archivo.cap --no-dictionary

# Con wordlist específica
python3 WiFiDecipher.py archivo.cap --wordlist /usr/share/wordlists/rockyou.txt

# Con wordlist personalizada
python3 WiFiDecipher.py archivo.cap --custom-wordlist mi_wordlist.txt

# Análisis solamente
python3 WiFiDecipher.py archivo.cap --analyze-only

# Verificar herramientas
python3 WiFiDecipher.py --check-tools
```

### 2. Scripts de Prueba
```bash
# Prueba interactiva
python3 test_wifi.py

# Prueba automática completa
python3 auto_test.py
```

### 3. Uso Avanzado
```bash
# Con BSSID específico
python3 WiFiDecipher.py archivo.cap --target-bssid 00:11:22:33:44:55

# Generar reporte detallado
python3 WiFiDecipher.py archivo.cap --report

# Modo verbose
python3 WiFiDecipher.py archivo.cap --verbose

# Múltiples archivos
for cap in *.cap; do python3 WiFiDecipher.py "$cap" --no-dictionary; done
```

## 📁 Estructura del Proyecto

```
WiFiDecipher/
├── WiFiDecipher.py              # Script principal
├── test_wifi.py                 # Script de prueba interactivo
├── auto_test.py                 # Script de prueba automático
├── README.md                    # Documentación
├── modules/                     # Módulos principales
│   ├── handshake_analyzer.py   # Análisis de handshakes
│   ├── non_dict_attacks.py     # Ataques sin diccionario
│   ├── dictionary_attacks.py   # Ataques con diccionario
│   ├── pattern_generator.py    # Generador de patrones
│   └── utils.py                # Utilidades
├── config/                      # Configuraciones
│   ├── default_passwords.py   # Contraseñas por defecto
│   ├── patterns.py            # Patrones inteligentes
│   └── wordlists.py           # Configuración de wordlists
└── results/                     # Resultados
    └── wifi_cracking_results_*.txt
```

## 🔧 Instalación y Configuración

### Requisitos
- Python 3.6+
- Kali Linux (recomendado)
- Herramientas de seguridad WiFi

### Instalación de Herramientas
```bash
# Herramientas esenciales
sudo apt update
sudo apt install aircrack-ng hashcat tshark

# Wordlists opcionales
sudo apt install wordlists seclists

# Herramientas adicionales (opcionales)
sudo apt install john cowpatty
```

### Verificación de Instalación
```bash
python3 WiFiDecipher.py --check-tools
```

## 📊 Ejemplo de Salida

```
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║    ██╗   ██╗ █████╗ ███╗   ██╗    ███████╗███████╗████████╗██╗   ██╗ ║
║    ╚██╗ ██╔╝██╔══██╗████╗  ██║    ██╔════╝██╔════╝╚══██╔══╝██║   ██║ ║
║     ╚████╔╝ ███████║██╔██╗ ██║    ███████╗█████╗     ██║   ██║   ██║ ║
║      ╚██╔╝  ██╔══██║██║╚██╗██║    ╚════██║██╔══╝     ██║   ██║   ██║ ║
║       ██║   ██║  ██║██║ ╚████║    ███████║███████╗   ██║   ╚██████╔╝ ║
║       ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═══╝    ╚══════╝╚══════╝   ╚═╝    ╚═════╝  ║
║                                                                      ║
║                     DESENCRIPTADOR WIFI AVANZADO                     ║
╚══════════════════════════════════════════════════════════════════════╝

[INICIO] Iniciando WiFiDecipher...
[INFO] Archivo objetivo: test.cap
[ANÁLISIS] Analizando archivo objetivo...

[¡ÉXITO!] Contraseña encontrada: MiPassword123
🔑 Método exitoso: Contraseñas por defecto
⏱️  Tiempo total: 45.2 segundos
📊 Total intentos: 156
```

## 📈 Wordlists Disponibles

El sistema incluye 6 wordlists organizadas por tiempo:

1. **Fasttrack Compact** (1-3s) - Contraseñas más comunes
2. **SecLists Top 1000** (10-30s) - Top 1000 contraseñas
3. **Metasploit Passwords** (15-45s) - Lista de Metasploit
4. **SecLists Top 10000** (30s-2m) - Top 10000 contraseñas
5. **RockYou Compressed** (5-30m) - RockYou completo (requiere confirmación)
6. **RockYou 75M** (10-45m) - Base de datos extendida (requiere confirmación)

## 🔍 Solución de Problemas

### Archivos sin Handshakes
- **Síntoma**: "No se encontró handshake válido"
- **Solución**: Verificar calidad del archivo .cap
- **Comando**: `python3 WiFiDecipher.py archivo.cap --analyze-only`

### Herramientas Faltantes
- **Síntoma**: "herramienta no encontrada"
- **Solución**: Instalar con `sudo apt install nombre_herramienta`
- **Verificar**: `python3 WiFiDecipher.py --check-tools`

### Falsos Positivos
- **Síntoma**: Contraseña aparentemente encontrada pero incorrecta
- **Solución**: El sistema incluye validación anti-falsos-positivos
- **Recomendación**: Usar `--report` para logs detallados

## 🎯 Mejores Prácticas

### 1. Estrategia de Ataque
- Comenzar siempre con `--no-dictionary` para ataques rápidos
- Usar wordlists progresivas si falla
- Probar patrones específicos del entorno

### 2. Optimización
- Usar hashcat con GPU para wordlists grandes
- Analizar archivos antes del ataque principal
- Guardar resultados con `--report`

### 3. Seguridad Legal
- Solo usar en redes propias o con autorización
- Respetar las leyes locales sobre seguridad informática
- Documentar todas las pruebas con logs

## 📝 Notas Técnicas

### Tipos de Encriptación Soportados
- ✅ WPA/WPA2/WPA3 (con handshakes)
- ⚠️ WEP (recomendado usar aircrack-ng directamente)
- ❌ Redes abiertas (sin encriptación)

### Limitaciones
- Requiere handshakes válidos para funcionar
- Wordlists grandes pueden requerir mucho tiempo
- GPU recomendada para ataques con diccionarios grandes

### Rendimiento Esperado
- **Ataques sin diccionario**: 1-30 segundos
- **Wordlists pequeñas**: 10-60 segundos  
- **Wordlists medianas**: 1-5 minutos
- **Wordlists grandes**: 5-30 minutos

## 🆚 Comparación con Otras Herramientas

### Vs Aircrack-ng
- **WiFiDecipher**: Automatizado, inteligente, multiherramienta
- **Aircrack-ng**: Manual, básico, una sola herramienta

### Vs HashCat
- **WiFiDecipher**: Específico WiFi, sin diccionario + diccionario
- **HashCat**: Genérico, solo diccionario, requiere conocimiento técnico

### Vs John the Ripper
- **WiFiDecipher**: Automatizado, análisis inteligente
- **John**: Manual, configuración compleja

## 🏆 Conclusión

WiFiDecipher representa una evolución significativa en herramientas de desencriptación WiFi, proporcionando:

1. **Automatización inteligente** que reduce la intervención manual
2. **Estrategia optimizada** que prioriza métodos eficientes
3. **Múltiples herramientas** integradas para máxima compatibilidad
4. **Análisis contextual** que mejora las tasas de éxito
5. **Validación rigurosa** que minimiza falsos positivos

Para usar el sistema, simplemente ejecuta:
```bash
cd /home/kali/Desktop/WiFiDecipher
python3 WiFiDecipher.py [tu_archivo.cap]
```

¡El desencriptador WiFi más avanzado y efectivo está listo para usar! 🔓🚀

