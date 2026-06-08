#!/usr/bin/env python3
"""
Advanced Asynchronous Port Scanner & Banner Grabber
Author: Mikaeil297 (https://github.com)
License: MIT
Description: A production-grade, highly concurrent network reconnaissance 
             tool implementing asynchronous I/O to perform port discovery, 
             service identification, and banner grabbing.
"""

import asyncio
import socket
import argparse
import ipaddress
import sys
import json
from datetime import datetime
from typing import List, Dict, Any, Tuple

# ANSI Terminal Colors for professional CLI experience
class Colors:
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# Comprehensive mapping of standard TCP services
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "Microsoft-DS", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt"
}

class AsyncPortScanner:
    def __init__(self, target: str, ports: List[int], timeout: float, concurrency: int):
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.results: List[Dict[str, Any]] = []

    async def _grab_banner(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> str:
        """Attempts to look for server-init greetings or safely probe for protocol banners."""
        try:
            # Client-first probe send (e.g., HTTP request to provoke a response)
            writer.write(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            await writer.drain()
            
            # Read banner response chunk
            data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
            banner = data.decode('utf-8', errors='ignore').replace('\r', '').replace('\n', ' ').strip()
            return banner[:60] if banner else "No banner response"
        except Exception:
            return "Banner grabbing timed out or failed"
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _scan_port(self, port: int) -> Tuple[int, bool, str, str]:
        """Performs non-blocking TCP handshakes and invokes banner parsing."""
        service = COMMON_SERVICES.get(port, "Unknown Service")
        async with self.semaphore:
            try:
                conn = asyncio.open_connection(self.target, port)
                reader, writer = await asyncio.wait_for(conn, timeout=self.timeout)
                
                # Connection succeeded -> Attempt banner extraction
                banner = await self._grab_banner(reader, writer)
                return port, True, service, banner
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return port, False, service, ""

    async def execute(self) -> List[Dict[str, Any]]:
        """Schedules and gathers asynchronous workers securely."""
        tasks = [self._scan_port(port) for port in self.ports]
        
        for future in asyncio.as_completed(tasks):
            port, is_open, service, banner = await future
            if is_open:
                print(f"{Colors.GREEN}[+] Port {port:<5} {Colors.ENDC} | "
                      f"{Colors.BLUE}{service:<14}{Colors.ENDC} | "
                      f"Banner: {Colors.YELLOW}{banner}{Colors.ENDC}")
                self.results.append({
                    "port": port,
                    "status": "open",
                    "service": service,
                    "banner": banner
                })
        return self.results

def validate_target(target_str: str) -> str:
    """Validates IPv4/IPv6 addresses and resolves domain names to valid IPs."""
    try:
        ip_obj = ipaddress.ip_address(target_str)
        scope = "PRIVATE" if ip_obj.is_private else "PUBLIC"
        print(f"[*] Target Scope determined as: {Colors.BOLD}{scope}{Colors.ENDC}")
        return target_str
    except ValueError:
        try:
            resolved_ip = socket.gethostbyname(target_str)
            print(f"[*] Resolved domain '{target_str}' to: {Colors.BOLD}{resolved_ip}{Colors.ENDC}")
            return resolved_ip
        except socket.gaierror:
            raise argparse.ArgumentTypeError(f"'{target_str}' cannot be resolved or is an invalid IP.")

def parse_port_range(port_str: str) -> List[int]:
    """Parses customized modern port criteria expressions."""
    ports = set()
    try:
        for chunk in port_str.split(','):
            if '-' in chunk:
                start, end = map(int, chunk.split('-'))
                if not (1 <= start <= 65535 and 1 <= end <= 65535): raise ValueError
                ports.update(range(start, end + 1))
            else:
                p = int(chunk)
                if not (1 <= p <= 65535): raise ValueError
                ports.add(p)
        return sorted(list(ports))
    except ValueError:
        raise argparse.ArgumentTypeError("Port specs must be comma/hyphen separated within 1-65535.")

def main():
    parser = argparse.ArgumentParser(
        description="Enterprise Asynchronous Port Scanner with Service Fingerprinting.",
        epilog="Authorized Security Diagnostics & Academic Framework Only."
    )
    parser.add_argument("target", type=validate_target, help="Target IP address or domain.")
    parser.add_argument("-p", "--ports", type=parse_port_range, required=True, 
                        help="Port parameters. Examples: '22,80,443' or '1-1024'.")
    parser.add_argument("-t", "--timeout", type=float, default=1.5, help="Handshake timeout in seconds (default: 1.5).")
    parser.add_argument("-c", "--concurrency", type=int, default=200, help="Maximum worker tasks allowed (default: 200).")
    parser.add_argument("-o", "--output", type=str, help="Save structured results to a local JSON output file.")

    args = parser.parse_args()

    print(f"\n{Colors.BOLD}{Colors.BLUE}=" * 65)
    print(f"Initializing Async Recon Engine at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Target Endpoint : {args.target}")
    print(f"Queue Load Size : {len(args.ports)} Ports")
    print(f"=" * 65 + f"{Colors.ENDC}")

    scanner = AsyncPortScanner(args.target, args.ports, args.timeout, args.concurrency)
    
    try:
        scan_results = asyncio.run(scanner.execute())
    except KeyboardInterrupt:
        print(f"\n{Colors.RED}[!] Process interrupted by user. Termination payload executed.{Colors.ENDC}")
        sys.exit(0)

    print(f"\n{Colors.BOLD}{Colors.BLUE}=" * 65)
    print(f"Scan complete. Found {len(scan_results)} active listening vector(s).")
    print(f"=" * 65 + f"{Colors.ENDC}")

    if args.output and scan_results:
        with open(args.output, "w") as f:
            json.dump({"target": args.target, "timestamp": str(datetime.now()), "results": scan_results}, f, indent=4)
        print(f"{Colors.GREEN}[*] Structured report compiled safely to: '{args.output}'{Colors.ENDC}\n")

if __name__ == "__main__":
    main()
