# WiFiDecipher - Desencriptador WiFi Avanzado

## 🎯 Descripción
Herramienta especializada en desencriptación de redes WiFi WPA/WPA2/WPA3 sin diccionario primero, luego con diccionarios. Diseñada para ser más efectiva que las herramientas genéricas.

## ✨ Características Principales

### 🔓 Ataques Sin Diccionario (Primero)
- **Contraseñas por defecto comunes**: Prueba automáticamente las contraseñas más frecuentes
- **Generación inteligente de patrones**: Crea patrones basados en información del entorno
- **Ataques heurísticos**: Usa información contextual para generar candidatos
- **Análisis de MAC address**: Extrae información del BSSID para patrones

### 📊 Ataques Con Diccionario (Segundo)
- **Wordlists progresivos**: Empieza con diccionarios pequeños y escala
- **Ataque híbrido**: Combina diccionario con reglas de mutación
- **Generación dinámica**: Crea diccionarios personalizados según el contexto

### 🛠️ Herramientas Integradas
- **Aircrack-ng**: Para archivos .cap/.pcap
- **HashCat**: Para rendimiento optimizado con GPU
- **John the Ripper**: Como alternativa robusta
- **Pyrit**: Para análisis avanzado (si disponible)

## 📁 Estructura del Proyecto
```
WiFiDecipher/
├── README.md
├── WiFiDecipher.py          # Script principal
├── modules/
│   ├── __init__.py
│   ├── handshake_analyzer.py # Análisis de handshakes
│   ├── dictionary_attacks.py # Ataques con diccionario
│   ├── non_dict_attacks.py   # Ataques sin diccionario
│   ├── pattern_generator.py  # Generador de patrones
│   └── utils.py             # Utilidades
├── config/
│   ├── default_passwords.py # Contraseñas por defecto
│   ├── patterns.py         # Patrones inteligentes
│   └── wordlists.py        # Configuración de diccionarios
└── results/
    └── cracked_networks.txt # Resultados guardados
```

## 🚀 Uso Rápido
```bash
# Análisis básico sin diccionario
python3 WiFiDecipher.py prueba1.cap

# Con diccionario específico
python3 WiFiDecipher.py prueba1.cap --wordlist /usr/share/wordlists/rockyou.txt

# Solo ataques sin diccionario
python3 WiFiDecipher.py prueba1.cap --no-dictionary

# Generar reporte detallado
python3 WiFiDecipher.py prueba1.cap --report
```

## 🎯 Estrategia de Ataque

### Fase 1: Ataques Sin Diccionario
1. Contraseñas por defecto más comunes
2. Patrones basados en el nombre de la red (ESSID)
3. Información extraída del BSSID
4. Patrones de fecha/año
5. Combinaciones numéricas comunes

### Fase 2: Ataques Con Diccionario
1. Wordlist pequeño (top 1000 contraseñas)
2. Wordlist mediano (top 10000 contraseñas)  
3. Wordlist completo (rockyou.txt)
4. Diccionarios especializados
5. Diccionarios personalizados generados

## 📈 Ventajas vs CryptoBreaker
- **Especialización**: Enfocado únicamente en WiFi (no disperso)
- **Estrategia progresiva**: Sin diccionario → diccionario pequeño → grande
- **Optimización**: Usa las mejores herramientas para cada tipo de ataque
- **Análisis inteligente**: Extrae información útil de los handshakes
- **Menos falsos positivos**: Validación rigurosa de resultados
- **Reportes detallados**: Logs completos de cada intento

## 🔧 Requisitos
- Python 3.6+
- Aircrack-ng
- HashCat (opcional, para mayor velocidad)
- John the Ripper (opcional)
- Wordlists (rockyou.txt, fasttrack.txt, etc.)

## 📝 Notas
- Diseñado específicamente para archivos .cap/.pcap con handshakes WPA/WPA2/WPA3
- Prioriza ataques sin diccionario antes que diccionarios grandes
- Incluye validación anti-falsos-positivos
- Guarda todos los resultados en archivos de log
