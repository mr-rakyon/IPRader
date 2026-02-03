#!/usr/bin/env python3
import os
import sys
import time
import socket
import platform
import csv
from datetime import datetime
from vendor_db import mac_vendors
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, BarColumn, TimeRemainingColumn
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.style import Style
import pyfiglet

class IPRadar:
    def __init__(self):
        self.console = Console()
        self.results = []
        self.scan_time = 0
        self.local_ip = self.get_local_ip()
        self.network_prefix = '.'.join(self.local_ip.split('.')[:3]) + '.'
        self.os_type = platform.system()
        
    def show_banner(self):
        """Display the tool banner"""
        banner = pyfiglet.figlet_format("IPRadar")
        self.console.print(f"[bold cyan]{banner}[/bold cyan]")
        self.console.print("\nDeveloped by :[bold green] Abdulrahman Mohammed [/bold green]\n\n\n")


        """self.console.print(Panel.fit(
            f"[bold]Advanced LAN Scanner[/bold] - Discover all devices on your network",
            border_style="blue",
            padding=(1, 2)
        ))"""
        
    def get_local_ip(self):
        """Get local IP address"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"
        
    def ping_host(self, ip):
        """Ping a host to check if it's alive"""
        try:
            if self.os_type == "Windows":
                response = os.system(f"ping -n 1 -w 100 {ip} > nul")
            else:
                response = os.system(f"ping -c 1 -W 1 {ip} > /dev/null 2>&1")
            return response == 0
        except Exception:
            return False
            
    def get_mac_address(self, ip):
        """Get MAC address using ARP (platform specific)"""
        try:
            if self.os_type == "Windows":
                arp_command = os.popen(f"arp -a {ip}").read()
                lines = arp_command.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[1].replace('-', ':').upper()
            else:  # Linux/macOS
                arp_command = os.popen(f"arp -n {ip}").read()
                lines = arp_command.split('\n')
                for line in lines:
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            return parts[2].upper()
            return "Unknown"
        except Exception:
            return "Unknown"
            
    def get_hostname(self, ip):
        """Try to resolve hostname from IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except (socket.herror, socket.gaierror):
            return "Unknown"
            
    def get_vendor(self, mac):
        """Lookup vendor from MAC address using local database"""
        if mac == "Unknown":
            return "Unknown"
            
        try:
            oui = mac[:8].upper()  # First 6 bytes (8 chars including colons)
            for vendor, prefixes in mac_vendors.items():
                for prefix in prefixes:
                    if oui.startswith(prefix.replace(':', '')):
                        return vendor
            return "Unknown"
        except Exception:
            return "Unknown"
            
    def guess_device_type(self, mac, hostname):
        """Guess device type based on MAC and hostname"""
        if mac == "Unknown":
            return "Unknown"
            
        vendor = self.get_vendor(mac)
        vendor_lower = vendor.lower()
        hostname_lower = hostname.lower()
        
        # Check for common device types
        if any(x in vendor_lower for x in ['router', 'gateway', 'cisco', 'tp-link', 'netgear', 'd-link']):
            return "Router"
        elif any(x in vendor_lower for x in ['apple', 'iphone', 'ipad', 'macbook']):
            return "Apple Device"
        elif any(x in vendor_lower for x in ['samsung', 'galaxy']):
            return "Samsung Device"
        elif any(x in vendor_lower for x in ['huawei', 'xiaomi', 'oppo', 'vivo', 'oneplus']):
            return "Mobile"
        elif any(x in vendor_lower for x in ['microsoft', 'surface']):
            return "Windows Device"
        elif any(x in hostname_lower for x in ['android', 'galaxy', 'iphone', 'ipad']):
            return "Mobile"
        elif any(x in hostname_lower for x in ['raspberry', 'pi']):
            return "Raspberry Pi"
        elif any(x in hostname_lower for x in ['pc', 'desktop', 'laptop', 'notebook', 'workstation']):
            return "Computer"
        elif any(x in vendor_lower for x in ['dell', 'hp', 'lenovo', 'acer', 'asus', 'toshiba']):
            return "Computer"
        else:
            return "Network Device"
            
    def guess_os(self, ttl):
        """Guess OS based on TTL value"""
        if ttl == 0 or ttl is None:
            return "Unknown"
            
        if 0 < ttl <= 64:
            return "Linux"
        elif 65 <= ttl <= 128:
            return "Windows"
        elif 129 <= ttl <= 255:
            return "Cisco/IOS"
        else:
            return "Unknown"
            
    def scan_network(self, start=1, end=255):
        """Scan the local network for devices"""
        self.results = []
        start_time = time.time()
        
        with Progress(
            "[progress.description]{task.description}",
            BarColumn(),
            "[progress.percentage]{task.percentage:>3.0f}%",
            TimeRemainingColumn(),
            console=self.console
        ) as progress:
            task = progress.add_task("[cyan]Scanning network...", total=end-start+1)
            
            for i in range(start, end+1):
                ip = f"{self.network_prefix}{i}"
                progress.update(task, advance=1, description=f"[cyan]Scanning {ip}")
                
                if self.ping_host(ip):
                    mac = self.get_mac_address(ip)
                    hostname = self.get_hostname(ip)
                    vendor = self.get_vendor(mac)
                    device_type = self.guess_device_type(mac, hostname)
                    
                    # Get TTL for OS guessing (simplified)
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect((ip, 80))  # Try common port
                        ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
                        s.close()
                    except:
                        ttl = None
                        
                    os_guess = self.guess_os(ttl)
                    
                    self.results.append({
                        'ip': ip,
                        'mac': mac,
                        'hostname': hostname,
                        'type': device_type,
                        'os': os_guess,
                        'vendor': vendor
                    })
                    
        self.scan_time = time.time() - start_time
        
    def display_results(self):
        """Display results in a rich table with enhanced formatting"""
        if not self.results:
            self.console.print(Panel(
                "[bold red]No devices found on the network![/bold red]",
                border_style="red"
            ))
            return
            
        # Create a styled table
        table = Table(
            title=f"[bold]Network Scan Results[/bold] - [green]{len(self.results)} devices found[/green]",
            box=box.ROUNDED,
            header_style="bold magenta",
            title_style="bold cyan",
            border_style="blue",
            show_lines=True,
            expand=True
        )
        
        # Define column styles
        table.add_column("#", style="cyan", justify="right", width=4)
        table.add_column("IP Address", style="bold green", min_width=15)
        table.add_column("MAC Address", style="bold yellow", min_width=17)
        table.add_column("Hostname", style="magenta", min_width=15)
        table.add_column("Device Type", style="bold blue", min_width=12)
        table.add_column("OS Guess", style="red", min_width=10)
        table.add_column("Vendor", style="white", min_width=20)
        
        # Add rows with conditional formatting
        for idx, device in enumerate(self.results, 1):
            # Determine row style based on device type
            row_style = None
            if "Router" in device['type']:
                row_style = Style(color="bright_cyan")
            elif "Mobile" in device['type']:
                row_style = Style(color="bright_green")
            elif "Computer" in device['type']:
                row_style = Style(color="bright_blue")
                
            table.add_row(
                str(idx),
                device['ip'],
                device['mac'],
                device['hostname'],
                device['type'],
                device['os'],
                device['vendor'],
                style=row_style
            )
            
        # Display the table
        self.console.print(table)
        
        # Show scan summary
        summary = Panel.fit(
            f"[bold]Scan Summary:[/bold]\n"
            f"• [green]Devices Found:[/green] {len(self.results)}\n"
            f"• [yellow]Scan Duration:[/yellow] {self.scan_time:.2f} seconds\n"
            f"• [blue]Local IP:[/blue] {self.local_ip}\n"
            f"• [magenta]Network Range:[/magenta] {self.network_prefix}1-255",
            title="[bold]Scan Information[/bold]",
            border_style="green"
        )
        self.console.print(summary)
            
    def save_results_prompt(self):
        """Prompt user to save results manually with custom path"""
        if not self.results:
            return
            
        self.console.print("\n[bold]Would you like to save the scan results?[/bold]")
        self.console.print("[yellow]Example paths:[/yellow]")
        self.console.print("• Windows: C:\\Users\\YourName\\Documents\\scan_results.csv")
        self.console.print("• Linux/macOS: /home/yourname/scan_results.csv\n")
        
        choice = self.console.input("[green]Enter full file path to save (or press Enter to skip): [/green]").strip()
        
        if choice:
            try:
                # Ensure the directory exists
                os.makedirs(os.path.dirname(choice), exist_ok=True)
                
                # Ensure the file has .csv extension
                filename = choice if choice.endswith('.csv') else f"{choice}.csv"
                
                with open(filename, mode='w', newline='') as file:
                    writer = csv.DictWriter(file, fieldnames=['ip', 'mac', 'hostname', 'type', 'os', 'vendor'])
                    writer.writeheader()
                    writer.writerows(self.results)
                self.console.print(f"[bold green]✓ Results saved to {os.path.abspath(filename)}[/bold green]")
            except Exception as e:
                self.console.print(f"[bold red]Error saving to CSV: {e}[/bold red]")
        else:
            self.console.print("[yellow]Results not saved.[/yellow]")
            
    def show_help(self):
        """Display help information"""
        help_text = Text()
        help_text.append("IPRadar v3 - Enhanced Network Scanner\n", style="bold cyan")
        help_text.append("\nUsage: ipradar [options]\n", style="bold")
        help_text.append("\nOptions:", style="bold underline")
        help_text.append("\n  -h, --help      Show this help message and exit", style="green")
        help_text.append("\n  -s, --scan      Perform a network scan (default action)", style="green")
        help_text.append("\n  -r, --range     Specify IP range (e.g., 1-100)", style="green")
        help_text.append("\n  -v, --version   Show version information", style="green")
        help_text.append("\n\nFeatures:", style="bold underline")
        help_text.append("\n  • Fast network scanning without admin privileges", style="blue")
        help_text.append("\n  • Detailed device information (IP, MAC, Hostname)", style="blue")
        help_text.append("\n  • Device type and OS detection", style="blue")
        help_text.append("\n  • Vendor identification from MAC address", style="blue")
        help_text.append("\n  • Interactive results display with rich formatting", style="blue")
        help_text.append("\n  • Manual save option for scan results", style="blue")
        
        self.console.print(Panel(
            help_text,
            title="Help",
            border_style="blue",
            padding=(1, 2)
        ))
        
    def show_version(self):
        """Display version information"""
        version_text = Text()
        version_text.append("IPRadar v3.0", style="bold cyan")
        version_text.append("\nEnhanced Network Scanner", style="bold")
        version_text.append("\n\nKey Features:", style="bold underline")
        version_text.append("\n  • Fast scanning without root/admin", style="green")
        version_text.append("\n  • Beautiful rich table output", style="green")
        version_text.append("\n  • Manual save functionality", style="green")
        version_text.append("\n  • Cross-platform support", style="green")
        version_text.append("\n\nLicense: MIT", style="italic")
        
        self.console.print(Panel(
            version_text,
            title="Version Information",
            border_style="green",
            padding=(1, 2)
        ))

def main():
    scanner = IPRadar()
    scanner.show_banner()
    
    # Parse command line arguments
    args = sys.argv[1:]
    ip_range = None
    
    if not args or '-h' in args or '--help' in args:
        scanner.show_help()
        return
        
    if '-v' in args or '--version' in args:
        scanner.show_version()
        return
        
    if '-r' in args or '--range' in args:
        try:
            idx = args.index('-r') if '-r' in args else args.index('--range')
            ip_range = args[idx+1]
        except (ValueError, IndexError):
            scanner.console.print("[bold red]Error: Invalid range specified[/bold red]")
            return
            
    # Perform scan
    if ip_range:
        try:
            start, end = map(int, ip_range.split('-'))
            scanner.scan_network(start, end)
        except ValueError:
            scanner.console.print("[bold red]Error: Invalid range format. Use start-end (e.g., 1-100)[/bold red]")
            return
    else:
        scanner.scan_network()
        
    # Display results and prompt for save
    scanner.display_results()
    scanner.save_results_prompt()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[red]Scan interrupted by user![/red]")
    except Exception as e:
        print(f"[red]Error: {e}[/red]")