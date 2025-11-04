import subprocess
import json
import os
import sys
import datetime
import socket
import ipaddress
import asyncio
import concurrent.futures
from pathlib import Path
from typing import List, Dict, Any, Optional
import xml.etree.ElementTree as ET
import yaml
import requests
from urllib.parse import urljoin
import threading
import time
import signal

from .utils import Colors, Config, ProgressTracker, NetworkScanner, VulnerabilityChecker

try:
    import click
    HAS_CLICK = True
except ImportError:
    HAS_CLICK = False

try:
    from jinja2 import Environment, FileSystemLoader
    HAS_JINJA2 = True
except ImportError:
    HAS_JINJA2 = False

class EnhancedNetworkReconPipeline:
    def __init__(self, target: str, output_dir: str = "recon_results", scan_mode: str = "standard", config_file: str = None):
        self.target = target
        self.output_dir = Path(output_dir)
        self.scan_mode = scan_mode
        self.config = Config.load_config(config_file)
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        self.scan_dir = self.output_dir / f"scan_{self.timestamp}"
        self.progress = ProgressTracker()
        self.results = {
            "target": target,
            "timestamp": self.timestamp,
            "scan_mode": scan_mode,
            "summary": {
                "open_ports": [],
                "services": [],
                "vulnerabilities": [],
                "host_status": "unknown"
            },
            "phases": {}
        }
        self.stop_event = threading.Event()
        
    def setup_directories(self):
        """Create output directory structure"""
        self.scan_dir.mkdir(parents=True, exist_ok=True)
        (self.scan_dir / "nmap").mkdir(exist_ok=True)
        (self.scan_dir / "vulnerabilities").mkdir(exist_ok=True)
        (self.scan_dir / "screenshots").mkdir(exist_ok=True)
        self.log(f"Created output directory: {self.scan_dir}", "success")
        
    def banner(self):
        """Display enhanced banner"""
        mode_display = {
            "quick": "Quick (Top 1000 ports)",
            "standard": "Standard (Top 10000 ports)",
            "full": "Full (All 65535 ports)"
        }
        
        banner = f"""
{Colors.CYAN}{'='*70}
    🚀 Enhanced Automated Network Reconnaissance Pipeline
    🎯 Target: {self.target}
    📊 Scan Mode: {mode_display.get(self.scan_mode, self.scan_mode)}
    ⚙️  Threads: {self.config['scan']['scan_threads']}
    🕐 Started: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
{'='*70}{Colors.END}
"""
        print(banner)
        
    def log(self, message: str, level: str = "info"):
        """Enhanced logging with emojis"""
        colors = {
            "info": Colors.BLUE,
            "success": Colors.GREEN,
            "warning": Colors.YELLOW,
            "error": Colors.RED
        }
        emojis = {
            "info": "ℹ️",
            "success": "✅",
            "warning": "⚠️",
            "error": "❌"
        }
        color = colors.get(level, Colors.BLUE)
        emoji = emojis.get(level, "ℹ️")
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{color}[{timestamp}] {emoji} {message}{Colors.END}")
        
    def run_command(self, cmd: List[str], output_file: str = None, timeout: int = None) -> Dict[str, Any]:
        """Enhanced command execution with better error handling"""
        if self.stop_event.is_set():
            return {"success": False, "error": "Scan stopped by user"}
            
        timeout = timeout or self.config['scan']['timeout']
        
        try:
            self.log(f"Running: {' '.join(cmd)}", "info")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            
            if output_file:
                output_path = self.scan_dir / output_file
                with open(output_path, 'w') as f:
                    f.write(result.stdout)
                    
            return {
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode
            }
        except subprocess.TimeoutExpired:
            self.log(f"Command timed out: {' '.join(cmd)}", "error")
            return {"success": False, "error": "Timeout"}
        except Exception as e:
            self.log(f"Error running command: {e}", "error")
            return {"success": False, "error": str(e)}
            
    def phase_1_enhanced_host_discovery(self):
        """Enhanced host discovery with multiple techniques"""
        self.progress.start_phase("Enhanced Host Discovery")
        phase_results = {
            "name": "Enhanced Host Discovery",
            "techniques": []
        }
        
        techniques = [
            ("ICMP Ping", ["ping", "-c", "3", "-W", "2", self.target]),
            ("TCP Ping", ["nmap", "-sn", "-PS22,80,443", self.target]),
            ("UDP Ping", ["nmap", "-sn", "-PU53", self.target]),
        ]
        
        for name, cmd in techniques:
            if self.stop_event.is_set():
                break
                
            self.log(f"Performing {name}...", "info")
            result = self.run_command(cmd, f"01_{name.lower().replace(' ', '_')}.md")
            
            technique_result = {
                "name": name,
                "success": result["success"],
                "command": " ".join(cmd)
            }
            
            if result["success"]:
                technique_result["findings"] = "Host is responsive"
                self.results["summary"]["host_status"] = "alive"
            else:
                technique_result["findings"] = "Host may be down or filtering probes"
                
            phase_results["techniques"].append(technique_result)
            
        # Enhanced DNS reconnaissance
        self.phase_1a_dns_enumeration(phase_results)
        
        self.results["phases"]["phase1"] = phase_results
        
    def phase_1a_dns_enumeration(self, phase_results):
        """DNS enumeration and reconnaissance"""
        if self.stop_event.is_set():
            return
            
        self.log("Performing DNS enumeration...", "info")
        
        dns_techniques = [
            ("A Record", ["nslookup", "-type=A", self.target]),
            ("MX Records", ["nslookup", "-type=MX", self.target]),
            ("NS Records", ["nslookup", "-type=NS", self.target]),
            ("Reverse DNS", ["nslookup", self.target]),
        ]
        
        for name, cmd in dns_techniques:
            result = self.run_command(cmd, f"01_dns_{name.lower().replace(' ', '_')}.md")
            phase_results["techniques"].append({
                "name": f"DNS {name}",
                "success": result["success"],
                "output_file": f"01_dns_{name.lower().replace(' ', '_')}.md"
            })
            
    def phase_2_advanced_port_scanning(self):
        """Advanced port scanning with multiple techniques"""
        self.progress.start_phase("Advanced Port Scanning")
        phase_results = {
            "name": "Advanced Port Scanning",
            "techniques": []
        }
        
        # Check for nmap
        has_nmap = self._check_nmap()
        
        if has_nmap:
            self._nmap_advanced_scanning(phase_results)
        else:
            self._fallback_advanced_scanning(phase_results)
            
        self.results["phases"]["phase2"] = phase_results
        
    def _nmap_advanced_scanning(self, phase_results):
        """Advanced nmap scanning techniques"""
        scan_techniques = [
            ("SYN Scan", ["nmap", "-sS", self.config['nmap']['timing_template'], self.target]),
            ("Connect Scan", ["nmap", "-sT", self.config['nmap']['timing_template'], self.target]),
            ("UDP Scan", ["nmap", "-sU", "-T3", self.target, "--top-ports", "100"]),
        ]
        
        for name, base_cmd in scan_techniques:
            if self.stop_event.is_set():
                break
                
            self.log(f"Running {name}...", "info")
            
            # Add port specification based on scan mode
            if self.scan_mode == "quick":
                cmd = base_cmd + ["--top-ports", str(self.config['scan']['top_ports']['quick'])]
            elif self.scan_mode == "standard":
                cmd = base_cmd + ["--top-ports", str(self.config['scan']['top_ports']['standard'])]
            else:
                cmd = base_cmd + ["-p-"]
                
            output_file = f"02_{name.lower().replace(' ', '_')}.md"
            result = self.run_command(cmd + ["-oN", str(self.scan_dir / output_file)])
            
            phase_results["techniques"].append({
                "name": name,
                "success": result["success"],
                "output_file": output_file
            })
            
        # Service detection
        if self.config['scan']['service_detection']:
            self.log("Performing comprehensive service detection...", "info")
            service_scan = self.run_command([
                "nmap", "-sV", "--version-all", "-O", 
                self.config['nmap']['timing_template'], self.target,
                "-oN", str(self.scan_dir / "02_service_detection.md")
            ])
            
            phase_results["techniques"].append({
                "name": "Service Version Detection",
                "success": service_scan["success"],
                "output_file": "02_service_detection.md"
            })
        
    def _fallback_advanced_scanning(self, phase_results):
        """Enhanced fallback scanning"""
        self.log("Performing threaded port scan...", "info")
        
        # Scan common ports asynchronously
        common_ports = self.config['scan']['common_ports']
        open_ports = NetworkScanner.async_port_scan(
            self.target, 
            common_ports,
            max_threads=self.config['scan']['scan_threads']
        )
        
        # Service fingerprinting for open ports
        services = []
        if self.config['scan']['service_detection']:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                future_to_port = {
                    executor.submit(NetworkScanner.service_fingerprinting, self.target, port): port 
                    for port in open_ports
                }
                
                for future in concurrent.futures.as_completed(future_to_port):
                    service_info = future.result()
                    services.append(service_info)
                
        # Save results
        with open(self.scan_dir / "02_advanced_port_scan.md", 'w') as f:
            f.write(f"Open ports: {open_ports}\n\n")
            f.write("Service information:\n")
            for service in services:
                f.write(f"Port {service['port']}: {service}\n")
                
        self.results["summary"]["open_ports"] = open_ports
        self.results["summary"]["services"] = services
        
        phase_results["techniques"].append({
            "name": "Threaded Port Scan",
            "success": True,
            "findings": f"Found {len(open_ports)} open ports"
        })
        
    def phase_3_comprehensive_service_scanning(self):
        """Comprehensive service scanning and enumeration"""
        self.progress.start_phase("Comprehensive Service Scanning")
        phase_results = {
            "name": "Service Enumeration",
            "techniques": []
        }
        
        # HTTP/HTTPS service checks
        self._http_service_checks(phase_results)
        
        # SSH service checks
        self._ssh_service_checks(phase_results)
        
        # Database service checks
        self._database_service_checks(phase_results)
        
        self.results["phases"]["phase3"] = phase_results
        
    def _http_service_checks(self, phase_results):
        """HTTP/HTTPS service enumeration"""
        http_ports = [80, 443, 8080, 8443, 8000, 8888]
        
        for port in http_ports:
            if port in self.results["summary"]["open_ports"]:
                self.log(f"Enumerating HTTP service on port {port}...", "info")
                
                schemes = ['https', 'http'] if port in [443, 8443] else ['http', 'https']
                
                for scheme in schemes:
                    url = f"{scheme}://{self.target}:{port}"
                    try:
                        response = requests.get(url, timeout=5, verify=False)
                        result = {
                            "url": url,
                            "status_code": response.status_code,
                            "headers": dict(response.headers),
                            "server": response.headers.get('Server', 'Unknown'),
                            "title": self._extract_page_title(response.text)
                        }
                        
                        with open(self.scan_dir / f"03_http_port_{port}_{scheme}.md", 'w') as f:
                            f.write(json.dumps(result, indent=2))
                            
                        phase_results["techniques"].append({
                            "name": f"HTTP Service Check ({scheme}://{self.target}:{port})",
                            "success": True,
                            "findings": f"Server: {result['server']}, Status: {result['status_code']}"
                        })
                        
                    except Exception as e:
                        phase_results["techniques"].append({
                            "name": f"HTTP Service Check ({scheme}://{self.target}:{port})",
                            "success": False,
                            "error": str(e)
                        })
                        
    def _ssh_service_checks(self, phase_results):
        """SSH service enumeration"""
        if 22 in self.results["summary"]["open_ports"]:
            self.log("Performing SSH service checks...", "info")
            
            # Basic SSH banner grab
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(5)
                    sock.connect((self.target, 22))
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    
                    with open(self.scan_dir / "03_ssh_banner.md", 'w') as f:
                        f.write(f"SSH Banner: {banner}\n")
                        
                    phase_results["techniques"].append({
                        "name": "SSH Banner Grab",
                        "success": True,
                        "findings": f"SSH Banner: {banner}"
                    })
                    
            except Exception as e:
                phase_results["techniques"].append({
                    "name": "SSH Banner Grab",
                    "success": False,
                    "error": str(e)
                })
                
    def _database_service_checks(self, phase_results):
        """Database service enumeration"""
        db_ports = {
            3306: "MySQL",
            5432: "PostgreSQL",
            1433: "MSSQL",
            1521: "Oracle",
            27017: "MongoDB"
        }
        
        for port, db_type in db_ports.items():
            if port in self.results["summary"]["open_ports"]:
                self.log(f"Checking {db_type} service on port {port}...", "info")
                
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                        sock.settimeout(3)
                        sock.connect((self.target, port))
                        # Try to receive any banner
                        try:
                            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        except:
                            banner = "No banner received"
                            
                        with open(self.scan_dir / f"03_{db_type.lower()}_check.md", 'w') as f:
                            f.write(f"{db_type} detected on port {port}\n")
                            f.write(f"Banner: {banner}\n")
                            
                        phase_results["techniques"].append({
                            "name": f"{db_type} Service Check",
                            "success": True,
                            "findings": f"{db_type} detected on port {port}"
                        })
                        
                except Exception as e:
                    phase_results["techniques"].append({
                        "name": f"{db_type} Service Check",
                        "success": False,
                        "error": str(e)
                    })
                        
    def _extract_page_title(self, html: str) -> str:
        """Extract page title from HTML"""
        try:
            start = html.find('<title>') + 7
            end = html.find('</title>')
            return html[start:end] if start > 6 and end > start else "No title"
        except:
            return "No title"
            
    def phase_4_advanced_vulnerability_assessment(self):
        """Advanced vulnerability assessment"""
        self.progress.start_phase("Vulnerability Assessment")
        phase_results = {
            "name": "Vulnerability Assessment",
            "techniques": []
        }
        
        # NSE script scanning
        if self._check_nmap():
            self.log("Running comprehensive NSE scripts...", "info")
            
            scripts = ['vuln', 'safe', 'discovery', 'default']
            for script_category in scripts:
                if self.stop_event.is_set():
                    break
                    
                result = self.run_command([
                    "nmap", "--script", script_category, self.target,
                    "-oN", str(self.scan_dir / f"04_nse_{script_category}.md")
                ], timeout=900)  # Longer timeout for NSE scripts
                
                phase_results["techniques"].append({
                    "name": f"NSE {script_category.title()} Scripts",
                    "success": result["success"],
                    "output_file": f"04_nse_{script_category}.md"
                })
                
        # Custom vulnerability checks
        self._custom_vulnerability_checks(phase_results)
        
        self.results["phases"]["phase4"] = phase_results
        
    def _custom_vulnerability_checks(self, phase_results):
        """Perform custom vulnerability checks"""
        self.log("Performing custom vulnerability checks...", "info")
        
        vulnerabilities = []
        
        # Check services for known vulnerabilities
        for service in self.results["summary"]["services"]:
            vulns = VulnerabilityChecker.check_common_vulnerabilities(service)
            vulnerabilities.extend(vulns)
            
        # Save vulnerability report
        with open(self.scan_dir / "04_vulnerability_report.md", 'w') as f:
            f.write("VULNERABILITY ASSESSMENT REPORT\n")
            f.write("=" * 50 + "\n\n")
            for i, vuln in enumerate(vulnerabilities, 1):
                f.write(f"{i}. {vuln}\n")
                
        self.results["summary"]["vulnerabilities"] = vulnerabilities
        
        phase_results["techniques"].append({
            "name": "Custom Vulnerability Checks",
            "success": True,
            "findings": f"Found {len(vulnerabilities)} potential vulnerabilities"
        })
        
    def generate_enhanced_reports(self):
        """Generate multiple report formats"""
        self.log("Generating comprehensive reports...", "info")
        
        # HTML Report
        if "html" in self.config['output']['formats']:
            if HAS_JINJA2:
                self._generate_html_report()
            else:
                self._generate_basic_html_report()
            
        # JSON Report
        if "json" in self.config['output']['formats']:
            self._generate_json_report()
        
        # Markdown Report
        if "md" in self.config['output']['formats']:
            self._generate_markdown_report()
        
        # Executive Summary
        self._generate_executive_summary()
        
    def _generate_html_report(self):
        """Generate HTML report using Jinja2"""
        try:
            # Create a simple template if file doesn't exist
            template_content = """
<!DOCTYPE html>
<html>
<head>
    <title>Enhanced Recon Report - {{ results.target }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background: #2c3e50; color: white; padding: 20px; }
        .summary { background: #ecf0f1; padding: 15px; margin: 10px 0; }
        .vulnerability { color: #e74c3c; font-weight: bold; }
        .success { color: #27ae60; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Enhanced Reconnaissance Report</h1>
        <p>Target: {{ results.target }} | Scan Date: {{ results.timestamp }}</p>
    </div>
    
    <div class="summary">
        <h2>Executive Summary</h2>
        <p><strong>Open Ports:</strong> {{ results.summary.open_ports|length }}</p>
        <p><strong>Services Found:</strong> {{ results.summary.services|length }}</p>
        <p><strong>Vulnerabilities:</strong> {{ results.summary.vulnerabilities|length }}</p>
        <p><strong>Host Status:</strong> {{ results.summary.host_status }}</p>
    </div>
    
    {% if results.summary.vulnerabilities %}
    <div class="vulnerabilities">
        <h2>Potential Vulnerabilities</h2>
        <ul>
        {% for vuln in results.summary.vulnerabilities %}
            <li class="vulnerability">{{ vuln }}</li>
        {% endfor %}
        </ul>
    </div>
    {% endif %}
</body>
</html>
"""
            # Write template to file if it doesn't exist
            template_path = Path("report_template.html")
            if not template_path.exists():
                with open(template_path, 'w') as f:
                    f.write(template_content)
            
            env = Environment(loader=FileSystemLoader('.'))
            template = env.get_template('report_template.html')
            html_content = template.render(results=self.results)
            
            with open(self.scan_dir / "recon_report.html", 'w') as f:
                f.write(html_content)
                
            self.log("HTML report generated successfully", "success")
        except Exception as e:
            self.log(f"Failed to generate HTML report: {e}", "warning")
            self._generate_basic_html_report()
            
    def _generate_basic_html_report(self):
        """Generate basic HTML report without Jinja2"""
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Enhanced Recon Report - {self.results['target']}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; }}
        .summary {{ background: #ecf0f1; padding: 15px; margin: 10px 0; }}
        .vulnerability {{ color: #e74c3c; font-weight: bold; }}
        .success {{ color: #27ae60; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Enhanced Reconnaissance Report</h1>
        <p>Target: {self.results['target']} | Scan Date: {self.results['timestamp']}</p>
    </div>
    
    <div class="summary">
        <h2>Executive Summary</h2>
        <p><strong>Open Ports:</strong> {len(self.results['summary']['open_ports'])}</p>
        <p><strong>Services Found:</strong> {len(self.results['summary']['services'])}</p>
        <p><strong>Vulnerabilities:</strong> {len(self.results['summary']['vulnerabilities'])}</p>
        <p><strong>Host Status:</strong> {self.results['summary']['host_status']}</p>
    </div>
"""
        
        if self.results['summary']['vulnerabilities']:
            html_content += """
    <div class="vulnerabilities">
        <h2>Potential Vulnerabilities</h2>
        <ul>
"""
            for vuln in self.results['summary']['vulnerabilities']:
                html_content += f'            <li class="vulnerability">{vuln}</li>\n'
            html_content += "        </ul>\n    </div>\n"
            
        html_content += "</body>\n</html>"
        
        with open(self.scan_dir / "recon_report_basic.html", 'w') as f:
            f.write(html_content)
        self.log("Basic HTML report generated", "success")
            
    def _generate_json_report(self):
        """Generate JSON report"""
        with open(self.scan_dir / "recon_results.json", 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        self.log("JSON report generated", "success")
            
    def _generate_markdown_report(self):
        """Generate Markdown report"""
        markdown = f"""# Network Reconnaissance Report

## Target: {self.results['target']}
**Scan Date:** {self.results['timestamp']}
**Scan Mode:** {self.results['scan_mode']}
**Configured Scan Threads:** {self.config.get('scan', {}).get('scan_threads', 'N/A')}
**Service Detection Enabled:** {self.config.get('scan', {}).get('service_detection', 'N/A')}

## Executive Summary
- **Host Status:** {self.results['summary']['host_status']}
- **Open Ports:** {len(self.results['summary']['open_ports'])}
- **Services Found:** {len(self.results['summary']['services'])}
- **Potential Vulnerabilities:** {len(self.results['summary']['vulnerabilities'])}

"""

        # Detailed Open Ports
        if self.results['summary']['open_ports']:
            markdown += "## Open Ports\n"
            for port in self.results['summary']['open_ports']:
                markdown += f"- Port `{port}` is open.\n"
            markdown += "\n"

        # Detailed Services
        if self.results['summary']['services']:
            markdown += "## Services Identified\n"
            for service in self.results['summary']['services']:
                markdown += f"**Port:** {service.get('port', 'N/A')}\n"
                markdown += f"  - **Protocol:** {service.get('protocol', 'TCP')}\n"
                markdown += f"  - **Service:** {service.get('name', 'Unknown')}\n"
                if service.get('banner'):
                    markdown += f"  - **Banner:**\n```\n{service['banner'].strip()}\n```\n"
                if service.get('product'):
                    markdown += f"  - **Product:** {service['product']}\n"
                if service.get('version'):
                    markdown += f"  - **Version:** {service['version']}\n"
                markdown += "\n"

        # Vulnerabilities
        if self.results['summary']['vulnerabilities']:
            markdown += "## Potential Vulnerabilities\n"
            for i, vuln in enumerate(self.results['summary']['vulnerabilities'], 1):
                markdown += f"{i}. {vuln}\n"
            markdown += "\n"

        # Phased Scan Results
        markdown += "## Phased Scan Overview\n"
        for phase_key, phase_data in self.results['phases'].items():
            markdown += f"### {phase_data['name']}\n"
            if 'techniques' in phase_data:
                for tech in phase_data['techniques']:
                    markdown += f"- **{tech['name']}:** {'✅ Success' if tech['success'] else '❌ Failed'}\n"
                    if tech.get('findings'):
                        markdown += f"  - Findings: {tech['findings']}\n"
                    if tech.get('output_file'):
                        markdown += f"  - Output File: `{tech['output_file']}`\n"
                    if tech.get('error'):
                        markdown += f"  - Error: {tech['error']}\n"
                markdown += "\n"

        with open(self.scan_dir / "recon_report.md", 'w') as f:
            f.write(markdown)
        self.log("Markdown report generated", "success")
            
    def _generate_executive_summary(self):
        """Generate executive summary"""
        summary = f"""
EXECUTIVE SUMMARY
=================

Target: {self.results['target']}
Scan Date: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
Scan Mode: {self.results['scan_mode'].upper()}

KEY FINDINGS:
-------------
- Host Status: {self.results['summary']['host_status'].upper()}
- Open Ports: {len(self.results['summary']['open_ports'])}
- Services Identified: {len(self.results['summary']['services'])}
- Potential Vulnerabilities: {len(self.results['summary']['vulnerabilities'])}

RECOMMENDATIONS:
---------------
1. Review open ports and close unnecessary services
2. Update services with known vulnerabilities
3. Implement proper firewall rules
4. Regular security assessments

SCAN COMPLETED: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
"""
        with open(self.scan_dir / "executive_summary.md", 'w') as f:
            f.write(summary)
        self.log("Executive summary generated", "success")
            
    def _check_nmap(self) -> bool:
        """Check if nmap is available"""
        try:
            subprocess.run(["nmap", "--version"], capture_output=True, check=True)
            return True
        except:
            return False
            
    def stop_scan(self):
        """Stop the ongoing scan"""
        self.log("Stopping scan...", "warning")
        self.stop_event.set()
        
    def run(self):
        """Execute the enhanced reconnaissance pipeline"""
        self.banner()
        self.setup_directories()
        
        # Setup signal handlers for graceful shutdown
        def signal_handler(signum, frame):
            self.stop_scan()
            
        signal.signal(signal.SIGINT, signal_handler)
        
        try:
            self.phase_1_enhanced_host_discovery()
            self.phase_2_advanced_port_scanning()
            self.phase_3_comprehensive_service_scanning()
            self.phase_4_advanced_vulnerability_assessment()
            self.generate_enhanced_reports()
            
            self.log("=" * 70, "success")
            self.log("🎉 ENHANCED RECONNAISSANCE COMPLETED SUCCESSFULLY", "success")
            self.log(f"📁 Results saved in: {self.scan_dir}", "success")
            self.log("=" * 70, "success")
            
            # Print quick summary
            print(f"\n{Colors.GREEN}📊 QUICK SUMMARY:{Colors.END}")
            print(f"  - Open Ports: {len(self.results['summary']['open_ports'])}")
            print(f"  - Services: {len(self.results['summary']['services'])}")
            print(f"  - Vulnerabilities: {len(self.results['summary']['vulnerabilities'])}")
            print(f"  - Host Status: {self.results['summary']['host_status']}")
            
        except KeyboardInterrupt:
            self.log("\nScan interrupted by user", "warning")
            sys.exit(1)
        except Exception as e:
            self.log(f"Error during reconnaissance: {e}", "error")
            import traceback
            traceback.print_exc()
            sys.exit(1)
