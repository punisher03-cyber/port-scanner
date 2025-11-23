import socket
import concurrent.futures
import sys

# Color codes for terminal output
RED = "\033[91m"
GREEN = "\033[92m"
RESET = "\033[0m"


# -------------------------------------------------------------
# Function: format_port_results
# Purpose: Format the scan results into a readable table with
#          colored open ports and banners.
# -------------------------------------------------------------
def format_port_results(results):
    formatted_results = "Port Scan Results:\n"
    
    # Table header
    formatted_results += "{:<8} {:<15} {:<10}\n".format("Port", "Service", "Status")
    formatted_results += '-' * 85 + "\n"
    
    # Loop through scan results
    for port, service, banner, status in results:
        if status:  # Only display open ports
            formatted_results += f"{RED}{port:<8} {service:<15} {'Open':<10}{RESET}\n"
            
            # Display banner if available
            if banner:
                banner_lines = banner.split('\n')
                for line in banner_lines:
                    formatted_results += f"{GREEN}{'':<8}{line}{RESET}\n"
    return formatted_results


# -------------------------------------------------------------
# Function: get_banner
# Purpose: Attempt to receive service banner from an open port.
# -------------------------------------------------------------
def get_banner(sock):
    try:
        sock.settimeout(1)
        banner = sock.recv(1024).decode().strip()
        return banner
    except:
        return ""  # Return empty string if no banner


# -------------------------------------------------------------
# Function: scan_port
# Purpose: Scan a single port and return: port, service name,
#          banner (if any), and status (open/closed).
# -------------------------------------------------------------
def scan_port(target_ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        # connect_ex returns 0 if connection successful
        result = sock.connect_ex((target_ip, port))

        if result == 0:
            # Try to get service name (http, ftp, ssh...)
            try:
                service = socket.getservbyport(port, 'tcp')
            except:
                service = 'Unknown'
            
            # Get banner if available
            banner = get_banner(sock)
            return port, service, banner, True
        else:
            return port, "", "", False
    except:
        return port, "", "", False
    finally:
        sock.close()


# -------------------------------------------------------------
# Function: port_scan
# Purpose: Runs a multi-threaded port scan between given port
#          ranges. Uses ThreadPoolExecutor for fast scanning.
# -------------------------------------------------------------
def port_scan(target_host, start_port, end_port):
    # Convert hostname to IP
    target_ip = socket.gethostbyname(target_host)
    print(f"Starting scan on host: {target_ip}")

    results = []
    
    # Use up to 400 threads for fast scanning
    with concurrent.futures.ThreadPoolExecutor(max_workers=400) as executor:
        # Submit all ports as separate tasks
        futures = {
            executor.submit(scan_port, target_ip, port): port
            for port in range(start_port, end_port + 1)
        }

        total_ports = end_port - start_port + 1

        # Process results as threads finish
        for i, future in enumerate(concurrent.futures.as_completed(futures), start=1):
            port, service, banner, status = future.result()
            results.append((port, service, banner, status))

            # Live progress update
            sys.stdout.write(f"\rProgress: {i}/{total_ports} ports scanned")
            sys.stdout.flush()

    sys.stdout.write("\n")
    
    # Print final formatted results
    print(format_port_results(results))



# -------------------------------------------------------------
# Main Program
# -------------------------------------------------------------
if __name__ == '__main__':
    target_host = input("Enter your target IP: ")
    start_port = int(input("Enter the start port: "))
    end_port = int(input("Enter end port: "))

    port_scan(target_host, start_port, end_port)
