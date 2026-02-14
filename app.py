from flask import Flask, render_template, request, send_file
import dns.resolver
import dns.query
import dns.zone
import datetime

app = Flask(__name__)


def dns_scan(domain):
    results = {}

    # ---------------- A RECORD ----------------
    try:
        answers = dns.resolver.resolve(domain, 'A')
        results['A'] = [rdata.to_text() for rdata in answers]
    except:
        results['A'] = ["No A record found"]

    # ---------------- MX RECORD ----------------
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        results['MX'] = [rdata.to_text() for rdata in answers]
    except:
        results['MX'] = ["No MX record found"]

    # ---------------- NS RECORD ----------------
    try:
        answers = dns.resolver.resolve(domain, 'NS')
        results['NS'] = [rdata.to_text() for rdata in answers]
    except:
        results['NS'] = ["No NS record found"]

    # ---------------- TXT RECORD ----------------
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        txt_records = [rdata.to_text() for rdata in answers]
        results['TXT'] = txt_records

        # SPF Detection
        if any("v=spf1" in record for record in txt_records):
            results['SPF'] = "SPF record found"
        else:
            results['SPF'] = "No SPF record found"

    except:
        results['TXT'] = ["No TXT record found"]
        results['SPF'] = "No SPF record found"

    # ---------------- DMARC CHECK (CORRECT METHOD) ----------------
    try:
        dmarc_answers = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
        dmarc_records = [rdata.to_text() for rdata in dmarc_answers]

        if any("v=DMARC1" in record for record in dmarc_records):
            results['DMARC'] = "DMARC record found"
        else:
            results['DMARC'] = "No DMARC record found"

    except:
        results['DMARC'] = "No DMARC record found"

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


@app.route('/', methods=['GET', 'POST'])
def home():
    if request.method == 'POST':
        domain = request.form['domain'].strip()

        results = dns_scan(domain)
        zone_status = check_zone_transfer(domain)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        return render_template(
            'index.html',
            results=results,
            zone_status=zone_status,
            domain=domain,
            timestamp=timestamp
        )

    return render_template('index.html')


@app.route('/download/<domain>')
def download(domain):
    results = dns_scan(domain)
    zone_status = check_zone_transfer(domain)

    filename = f"{domain}_report.txt"

    with open(filename, "w") as f:
        f.write("DNS Recon Security Report\n")
        f.write("=" * 40 + "\n")
        f.write(f"Target Domain: {domain}\n")
        f.write(f"Zone Transfer Status: {zone_status}\n")
        f.write(f"Generated On: {datetime.datetime.now()}\n\n")

        for record, values in results.items():
            f.write(f"{record}:\n")

            if isinstance(values, list):
                for value in values:
                    f.write(f"  - {value}\n")
            else:
                f.write(f"  - {values}\n")

            f.write("\n")

    return send_file(filename, as_attachment=True)


if __name__ == '__main__':
    app.run(debug=True)
