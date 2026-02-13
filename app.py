from flask import Flask, render_template, request, send_file
import dns.resolver
import dns.query
import dns.zone
from datetime import datetime
import os

app = Flask(__name__)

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
                dns.zone.from_xfr(dns.query.xfr(str(ns), domain))
                return "VULNERABLE"
            except:
                continue
        return "SECURE"
    except:
        return "CHECK FAILED"

def generate_report(domain, results, zone_status):
    filename = f"{domain}_report.txt"
    with open(filename, "w") as f:
        f.write("DNS Recon Report\n")
        f.write("="*50 + "\n")
        f.write(f"Domain: {domain}\n")
        f.write(f"Scan Time: {datetime.now()}\n\n")

        for record, values in results.items():
            f.write(f"{record} Records:\n")
            for v in values:
                f.write(f"  - {v}\n")
            f.write("\n")

        f.write(f"Zone Transfer Status: {zone_status}\n")

    return filename

@app.route("/", methods=["GET", "POST"])
def home():
    results = None
    zone_status = None
    timestamp = None
    domain = None

    if request.method == "POST":
        domain = request.form["domain"]
        results = get_records(domain)
        zone_status = check_zone_transfer(domain)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        generate_report(domain, results, zone_status)

    return render_template("index.html",
                           results=results,
                           zone_status=zone_status,
                           timestamp=timestamp,
                           domain=domain)

@app.route("/download/<domain>")
def download(domain):
    filename = f"{domain}_report.txt"
    return send_file(filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)
