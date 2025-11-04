import yaml
from pathlib import Path
import threading
import socket
import concurrent.futures
from typing import List, Dict, Any

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'

class Config:
    """Configuration management"""
    DEFAULT_CONFIG = {
        'scan': {
            'timeout': 600,
            'scan_threads': 10, # Changed from max_threads
            'service_detection': True, # Added new option
            'common_ports': [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017],
            'top_ports': {
                'quick': 1000,
                'standard': 10000,
                'full': 65535
            }
        },
        'output': {
            'formats': ['html', 'json', 'markdown'],
            'include_timestamp': True
        },
        'nmap': {
            'timing_template': '-T4',
            'scripts': ['vuln', 'safe', 'discovery']
        }
    }
    
    @classmethod
    def load_config(cls, config_file: str = None):
        """Load configuration from file or use defaults"""
        if config_file and Path(config_file).exists():
            with open(config_file, 'r') as f:
                return yaml.safe_load(f)
        return cls.DEFAULT_CONFIG

class ProgressTracker:
    """Track scan progress"""
    def __init__(self, total_phases: int = 4):
        self.current_phase = 0
        self.total_phases = total_phases
        self.phase_progress = 0
        self.total_progress = 0
        
    def start_phase(self, phase_name: str):
        self.current_phase += 1
        self.phase_progress = 0
        print(f"{Colors.CYAN}[Phase {self.current_phase}/{self.total_phases}] {phase_name}{Colors.END}")
        
    def update_phase_progress(self, progress: int, total: int):
        self.phase_progress = (progress / total) * 100
        self.total_progress = ((self.current_phase - 1) / self.total_phases) * 100 + (self.phase_progress / self.total_phases)
        self._display_progress()
        
    def _display_progress(self):
        bar_length = 30
        filled_length = int(bar_length * self.total_progress / 100)
        bar = '█' * filled_length + '░' * (bar_length - filled_length)
        print(f"\r{Colors.BLUE}[{bar}] {self.total_progress:.1f}%{Colors.END}", end='', flush=True)

class NetworkScanner:
    """Enhanced network scanning capabilities"""
    
    @staticmethod
    def async_port_scan(target: str, ports: List[int], timeout: float = 1.0, max_threads: int = 50) -> List[int]:
        """Perform asynchronous port scanning"""
        open_ports = []
        lock = threading.Lock()
        
        def check_port(port):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    result = sock.connect_ex((target, port))
                    if result == 0:
                        with lock:
                            open_ports.append(port)
            except:
                pass
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
            executor.map(check_port, ports)
            
        return sorted(open_ports)
    
    @staticmethod
    def service_fingerprinting(target: str, port: int) -> Dict[str, Any]:
        """Enhanced service fingerprinting"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.connect((target, port))
                
                # Send basic probes for common services
                if port in [80, 443, 8080, 8443]:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                elif port == 21:
                    sock.send(b"SYST\r\n")
                elif port == 22:
                    # SSH doesn't need send, just receive banner
                    pass
                
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return {'banner': banner.strip(), 'port': port, 'status': 'open'}
                
        except Exception as e:
            return {'port': port, 'status': 'error', 'error': str(e)}

class VulnerabilityChecker:
    """Basic vulnerability checks"""
    
    @staticmethod
    def check_common_vulnerabilities(service_info: Dict[str, Any]) -> List[str]:
        """Check for common vulnerabilities based on service info"""
        vulnerabilities = []
        banner = service_info.get('banner', '').lower()
        
        # Example checks (simplified)
        if 'apache' in banner and '2.4.49' in banner:
            vulnerabilities.append('CVE-2021-41773: Apache Path Traversal')
        if 'openssh' in banner and '7.0' in banner:
            vulnerabilities.append('Potential SSH vulnerabilities in older versions')
        if 'iis' in banner and '7.0' in banner:
            vulnerabilities.append('Potential IIS vulnerabilities')
            
        return vulnerabilities
