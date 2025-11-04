#!/usr/bin/env python3
"""
Enhanced Automated Network Reconnaissance Pipeline
A comprehensive tool for network discovery, scanning, and reporting
"""

import sys
import argparse
import ipaddress

from recon_lib.scanner import EnhancedNetworkReconPipeline
from recon_lib.utils import Colors

def main():
    """Main function with argument parsing"""
    parser = argparse.ArgumentParser(description='Enhanced Network Reconnaissance Pipeline')
    parser.add_argument('-t', '--target', required=True, help='Target IP or hostname')
    parser.add_argument('-o', '--output', default='recon_results', help='Output directory')
    parser.add_argument('-m', '--mode', choices=['quick', 'standard', 'full'], 
                       default='standard', help='Scan mode')
    parser.add_argument('-c', '--config', help='Configuration file')
    parser.add_argument('--threads', type=int, default=10, help='Maximum threads')
    
    args = parser.parse_args()
    
    # Validate target
    try:
        ipaddress.ip_address(args.target)
    except ValueError:
        # It's a hostname
        if not args.target.strip():
            print(f"{Colors.RED}Error: Invalid target specified{Colors.END}")
            sys.exit(1)
    
    # Create and run pipeline
    pipeline = EnhancedNetworkReconPipeline(
        target=args.target,
        output_dir=args.output,
        scan_mode=args.mode,
        config_file=args.config
    )
    
    # Update thread configuration
    if args.threads:
        pipeline.config['scan']['max_threads'] = args.threads
        
    pipeline.run()

if __name__ == "__main__":
    main()
