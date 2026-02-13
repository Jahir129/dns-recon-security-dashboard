import dns.resolver
import dns.query
import dns.zone
from datetime import datetime

def print_banner():
    print("=" * 50)
    print("DNS Recon & Security Analyzer")
    print("=" * 50)

def get_records(domain):
    results = {}
    record_types = ['A', 'MX', 'NS']

    for record in record_types:
        try:
            answers = dns.resolver.resolve(domain, record)
            results[record] = [str(r) for r in answers]
        except:
            results[record] = ["No record found"]

    return results

def check_zone_transfer(domain):
    try:
        ns_records = dns.resolver.resolve(domain, 'NS')

        for ns in ns_records:
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(str(ns), domain))
                return f"[VULNERABLE] Zone transfer successful via {ns}"
            except:
                continue

        return "Zone transfer not allowed."

    except:
        return "Zone transfer check failed."

def save_report(domain, results, zone_result):
    filename = f"{domain}_report.txt"

    with open(filename, "w") as file:
        file.write("DNS Recon Report\n")
        file.write("=" * 50 + "\n")
        file.write(f"Target Domain: {domain}\n")
        file.write(f"Generated On: {datetime.now()}\n\n")

        for record_type, values in results.items():
            file.write(f"{record_type} Records:\n")
            for value in values:
                file.write(f"   -> {value}\n")
            file.write("\n")

        file.write("Zone Transfer Check:\n")
        file.write(f"   -> {zone_result}\n")

    print(f"\n[+] Report saved as {filename}")

def main():
    print_banner()
    domain = input("Enter target domain: ").strip()

    print("\n[*] Enumerating DNS records...")
    results = get_records(domain)

    print("[*] Checking zone transfer...")
    zone_result = check_zone_transfer(domain)

    for record_type, values in results.items():
        print(f"\n[+] {record_type} Records:")
        for value in values:
            print(f"    -> {value}")

    print(f"\n[+] Zone Transfer Result: {zone_result}")

    save_report(domain, results, zone_result)

if __name__ == "__main__":
    main()
