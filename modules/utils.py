"""
Utilidades para WiFiDecipher
Funciones auxiliares y herramientas de soporte
"""

import os
import subprocess
import time
from datetime import datetime
from typing import Dict, List, Optional

class WiFiUtils:
    """Clase de utilidades para WiFiDecipher"""
    
    def __init__(self):
        self.results_dir = "/home/kali/Desktop/WiFiDecipher/results"
        self.ensure_results_dir()
    
    def ensure_results_dir(self):
        """Asegura que el directorio de resultados existe"""
        os.makedirs(self.results_dir, exist_ok=True)
    
    def check_required_tools(self) -> Dict[str, bool]:
        """Verifica que las herramientas necesarias estén instaladas"""
        tools = {
            'aircrack-ng': '/usr/bin/aircrack-ng',
            'hashcat': '/usr/bin/hashcat',
            'tshark': '/usr/bin/tshark',
            'cap2hccapx': '/usr/bin/cap2hccapx'
        }
        
        available = {}
        
        print("[INFO] Verificando herramientas instaladas...")
        for tool_name, tool_path in tools.items():
            if os.path.exists(tool_path):
                available[tool_name] = True
                print(f"  ✅ {tool_name}: {tool_path}")
            else:
                available[tool_name] = False
                print(f"  ❌ {tool_name}: No encontrado")
        
        # Herramientas opcionales
        optional_tools = {
            'cowpatty': '/usr/bin/cowpatty',
            'pyrit': '/usr/bin/pyrit'
        }
        
        print("\n[INFO] Herramientas opcionales:")
        for tool_name, tool_path in optional_tools.items():
            if os.path.exists(tool_path):
                print(f"  ✅ {tool_name}: {tool_path}")
            else:
                print(f"  ⚠️  {tool_name}: No encontrado (opcional)")
        
        return available
    
    def save_results(self, results: Dict, filename: str = None) -> str:
        """Guarda los resultados en un archivo"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"wifi_cracking_results_{timestamp}.txt"
        
        filepath = os.path.join(self.results_dir, filename)
        
        with open(filepath, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("RESULTADOS DE DESENCRIPTACIÓN WIFI\n")
            f.write("=" * 80 + "\n")
            f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 80 + "\n\n")
            
            # Escribir resultados detallados
            for key, value in results.items():
                f.write(f"{key.upper().replace('_', ' ')}: {value}\n")
            
            f.write("\n" + "=" * 80 + "\n")
            f.write("FIN DEL REPORTE\n")
            f.write("=" * 80 + "\n")
        
        print(f"[INFO] Resultados guardados en: {filepath}")
        return filepath
    
    def load_previous_results(self, target_file: str) -> Optional[Dict]:
        """Carga resultados previos si existen"""
        results_files = []
        
        if os.path.exists(self.results_dir):
            for filename in os.listdir(self.results_dir):
                if filename.endswith('.txt') and target_file in filename:
                    results_files.append(os.path.join(self.results_dir, filename))
        
        if not results_files:
            return None
        
        # Ordenar por fecha (más reciente primero)
        results_files.sort(key=os.path.getmtime, reverse=True)
        
        try:
            with open(results_files[0], 'r') as f:
                content = f.read()
                
            # Parsear resultados básicos
            results = {}
            lines = content.split('\n')
            
            for line in lines:
                if ':' in line and not line.startswith('='):
                    key, value = line.split(':', 1)
                    results[key.strip().upper().replace(' ', '_')] = value.strip()
            
            return results
            
        except Exception as e:
            print(f"[WARNING] Error cargando resultados previos: {e}")
            return None
    
    def get_file_info(self, filepath: str) -> Dict:
        """Obtiene información detallada de un archivo"""
        info = {
            'filepath': filepath,
            'exists': False,
            'size': 0,
            'size_mb': 0,
            'extension': '',
            'readable': False,
            'errors': []
        }
        
        try:
            if os.path.exists(filepath):
                info['exists'] = True
                info['size'] = os.path.getsize(filepath)
                info['size_mb'] = info['size'] / (1024 * 1024)
                info['extension'] = os.path.splitext(filepath)[1].lower()
                
                # Verificar si es legible
                try:
                    with open(filepath, 'rb') as f:
                        f.read(1024)  # Leer primer KB
                    info['readable'] = True
                except Exception as e:
                    info['errors'].append(f"Error leyendo archivo: {str(e)}")
            else:
                info['errors'].append("Archivo no encontrado")
                
        except Exception as e:
            info['errors'].append(f"Error obteniendo info: {str(e)}")
        
        return info
    
    def validate_cap_file(self, cap_file: str) -> Dict:
        """Valida que un archivo .cap sea válido para ataques WiFi"""
        validation = {
            'valid': False,
            'errors': [],
            'warnings': [],
            'recommendations': []
        }
        
        file_info = self.get_file_info(cap_file)
        
        if not file_info['exists']:
            validation['errors'].append("El archivo no existe")
            return validation
        
        if file_info['size'] == 0:
            validation['errors'].append("El archivo está vacío")
            return validation
        
        if file_info['size_mb'] > 100:  # 100MB
            validation['warnings'].append("Archivo muy grande (>100MB), puede ser lento de procesar")
        
        # Verificar extensión
        valid_extensions = ['.cap', '.pcap', '.pcapng']
        if file_info['extension'] not in valid_extensions:
            validation['errors'].append(f"Extensión no válida. Esperadas: {valid_extensions}")
        else:
            validation['valid'] = True
        
        # Verificar formato con file command
        try:
            result = subprocess.run(['file', cap_file], capture_output=True, text=True)
            file_output = result.stdout.lower()
            
            if 'pcap' not in file_output and 'wireless' not in file_output:
                validation['warnings'].append("El archivo podría no ser una captura de red válida")
            
            if '802.11' in file_output or 'wireless' in file_output:
                validation['recommendations'].append("Archivo parece ser una captura WiFi válida")
            
        except Exception as e:
            validation['warnings'].append(f"No se pudo verificar el formato: {str(e)}")
        
        return validation
    
    def format_time(self, seconds: float) -> str:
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
    
    def format_number(self, number: int) -> str:
        """Formatea números grandes con separadores de miles"""
        return f"{number:,}"
    
    def get_system_info(self) -> Dict:
        """Obtiene información del sistema"""
        info = {
            'platform': '',
            'python_version': '',
            'available_tools': {},
            'memory_info': {},
            'cpu_info': {}
        }
        
        try:
            # Plataforma
            import platform
            info['platform'] = f"{platform.system()} {platform.release()}"
            info['python_version'] = platform.python_version()
            
            # Información de memoria
            try:
                with open('/proc/meminfo', 'r') as f:
                    meminfo = f.read()
                
                for line in meminfo.split('\n'):
                    if 'MemTotal:' in line:
                        mem_total = int(line.split()[1]) * 1024  # KB to bytes
                        info['memory_info']['total'] = self.format_bytes(mem_total)
                    elif 'MemAvailable:' in line:
                        mem_avail = int(line.split()[1]) * 1024
                        info['memory_info']['available'] = self.format_bytes(mem_avail)
            except:
                pass
            
            # CPU info
            try:
                with open('/proc/cpuinfo', 'r') as f:
                    cpuinfo = f.read()
                
                cores = 0
                for line in cpuinfo.split('\n'):
                    if line.startswith('processor'):
                        cores += 1
                
                info['cpu_info']['cores'] = cores
            except:
                pass
            
            # Herramientas disponibles
            info['available_tools'] = self.check_required_tools()
            
        except Exception as e:
            info['error'] = str(e)
        
        return info
    
    def format_bytes(self, bytes_val: int) -> str:
        """Formatea bytes a formato legible"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_val < 1024.0:
                return f"{bytes_val:.1f} {unit}"
            bytes_val /= 1024.0
        return f"{bytes_val:.1f} PB"
    
    def create_progress_bar(self, current: int, total: int, width: int = 50) -> str:
        """Crea una barra de progreso visual"""
        if total == 0:
            return "[" + " " * width + "] 0%"
        
        percent = current / total
        filled = int(width * percent)
        bar = "█" * filled + "░" * (width - filled)
        
        return f"[{bar}] {percent*100:.1f}%"
    
    def ask_user_confirmation(self, message: str, default: str = 'n') -> bool:
        """Pregunta al usuario con opción de confirmación"""
        if default.lower() in ['s', 'si', 'sí', 'y', 'yes']:
            prompt = f"{message} (S/n): "
        else:
            prompt = f"{message} (s/N): "
        
        try:
            response = input(prompt).lower().strip()
            
            if not response:
                response = default
            
            return response in ['s', 'si', 'sí', 'y', 'yes']
        except (KeyboardInterrupt, EOFError):
            print("\n[INFO] Operación cancelada por el usuario")
            return False
    
    def run_command_with_timeout(self, cmd: List[str], timeout: int = 300) -> Dict:
        """Ejecuta un comando con timeout y retorna información"""
        result = {
            'success': False,
            'output': '',
            'error': '',
            'return_code': -1,
            'timeout': False
        }
        
        try:
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            
            result['success'] = process.returncode == 0
            result['output'] = process.stdout
            result['error'] = process.stderr
            result['return_code'] = process.returncode
            
        except subprocess.TimeoutExpired:
            result['timeout'] = True
            result['error'] = f"Comando excedió timeout de {timeout} segundos"
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def cleanup_temp_files(self):
        """Limpia archivos temporales"""
        temp_patterns = [
            '/tmp/*.hccapx',
            '/tmp/*.cap',
            '/tmp/wordlist_*.txt',
            '/tmp/pattern_*.txt'
        ]
        
        import glob
        for pattern in temp_patterns:
            for filepath in glob.glob(pattern):
                try:
                    os.remove(filepath)
                except:
                    pass
        
        print("[INFO] Archivos temporales limpiados")
