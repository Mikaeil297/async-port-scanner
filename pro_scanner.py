import asyncio
import sys
import json
from datetime import datetime

# Common Port-to-Service Registry
SERVICE_MAP = {
    22: "SSH", 80: "HTTP", 443: "HTTPS", 21: "FTP", 
    23: "Telnet", 25: "SMTP", 53: "DNS", 3306: "MySQL"
}

async def grab_banner(reader, writer, port):
    """Executes safe protocol handshakes to extract application signatures."""
    try:
        if port == 80 or port == 443:
            # Send standard raw HTTP HEAD request to extract Web server tokens safely
            writer.write(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            await writer.drain()
        
        data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        response = data.decode('utf-8', errors='ignore').strip()
        
        for line in response.split('\n'):
            if "Server:" in line:
                return line.replace("Server:", "").strip()
        return response[:50] if response else "Open (No Banner)"
    except:
        return "Open (Banner Grab Throttled)"

async def scan_port(semaphore, target, port, delay):
    """Scans individual target ports asynchronously while managing request delays."""
    async with semaphore:
        await asyncio.sleep(delay) # Intelligent anti-firewall pacing
        service = SERVICE_MAP.get(port, "Unknown Service")
        
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port), timeout=2.0
            )
            
            banner = await grab_banner(reader, writer, port)
            writer.close()
            await writer.wait_closed()
            
            print(f"[+] Port {port:5} | {service:15} | Banner: {banner}")
            return {"port": port, "status": "open", "service": service, "banner": banner}
            
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

async def main():
    if len(sys.argv) < 2:
        print("Usage: python pro_scanner.py <target> [ports: 80,443 or 1-100] [concurrency] [delay_ms]")
        return

    target = sys.argv[1]
    
    # Parse customized Port ranges or Lists
    ports = [80, 443]
    if len(sys.argv) > 2:
        port_arg = sys.argv[2]
        if "-" in port_arg:
            start, end = map(int, port_arg.split("-"))
            ports = list(range(start, end + 1))
        else:
            ports = [int(p) for p in port_arg.split(",")]

    # Parse optimization parameters
    concurrency = int(sys.argv[3]) if len(sys.argv) > 3 else 50
    delay_ms = float(sys.argv[4]) if len(sys.argv) > 4 else 10
    delay_seconds = delay_ms / 1000.0

    print(f"[*] Resolving target hostname: {target}")
    try:
        loop = asyncio.get_event_loop()
        target_ip = (await loop.getaddrinfo(target, None))[0][4][0]
        print(f"[+] Target Resolved to IP: {target_ip}")
    except Exception as e:
        print(f"[-] DNS Resolution failed for '{target}': {e}")
        return

    print(f"[*] Initializing Pro Async Scan Engine at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Queue Size: {len(ports)} Ports | Concurrency Limit: {concurrency} | Delay: {delay_ms}ms")
    print("=" * 75)

    semaphore = asyncio.BoundedSemaphore(concurrency)
    tasks = [scan_port(semaphore, target_ip, port, delay_seconds) for port in ports]
    results = await asyncio.gather(*tasks)
    
    open_ports = [r for r in results if r is not None]
    
    output_data = {
        "target": target,
        "ip": target_ip,
        "scan_time": datetime.now().isoformat(),
        "open_ports": open_ports
    }
    
    with open("pro_report.json", "w") as f:
        json.dump(output_data, f, indent=4)
        
    print("=" * 75)
    print(f"[ * ] Scan complete. Found {len(open_ports)} open ports. JSON report saved to 'pro_report.json'")

if __name__ == "__main__":
    asyncio.run(main())
