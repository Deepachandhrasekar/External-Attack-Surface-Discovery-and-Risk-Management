from flask import Flask, render_template, request
from utils.target_check import is_valid_target
from scanner.port_scan import scan_ports
from scanner.dns_enum import dns_enum
from scanner.ssl_tls import ssl_scan
from scanner.ssh_check import ssh_check
from risk_engine.rules import apply_rules
from risk_engine.scorer import calculate_risk_score

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form["target"]

        if not is_valid_target(target):
            return render_template("index.html", error="Invalid or private IP")

        scan_results = {}
        scan_results["ports"], scan_results["services"] = scan_ports(target)

        scan_results["dns"] = dns_enum(target)
        scan_results["ssl"] = ssl_scan(target)
        scan_results["ssh"] = ssh_check(target)

        findings = apply_rules(scan_results)
        risk = calculate_risk_score(findings)

        return render_template(
            "report.html",
            target=target,
            scan=scan_results,
            findings=findings,
            risk=risk
        )

    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True)
