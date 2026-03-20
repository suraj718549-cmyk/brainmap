import shodan
import requests
import sys
import json
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
import pyfiglet

console = Console()

SHODAN_API_KEY = "yd20OBZY8HO2xj2l0ROHTl7iV5puc3td"
VIRUSTOTAL_API_KEY = "75fe1cb890b35aa354e9e275c0701eaa8d11ab96ef823c7870ccae71b65ebbf4"
ABUSEIPDB_API_KEY = "c321f3fe3a290d98223917be01285a70d4f784644ace0ba2fe5c489aa8e5a91d8e74ee03f55d8bf9"

def banner():
    ascii_art = pyfiglet.figlet_format("BRAINMAP", font="slant")
    console.print(f"[bold red]{ascii_art}[/bold red]")
    console.print(Panel("[bold green]AI Threat Intelligence Dashboard v1.0[/bold green]\n[yellow]Ethical Use Only — Educational Purpose[/yellow]", style="bold red"))

def get_geolocation(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = r.json()
        return data
    except:
        return {}

def check_shodan(ip):
    try:
        api = shodan.Shodan(SHODAN_API_KEY)
        result = api.host(ip)
        return result
    except shodan.APIError as e:
        return {"error": str(e)}

def check_virustotal(ip):
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        r = requests.get(url, headers=headers, timeout=10)
        return r.json()
    except:
        return {}

def check_abuseipdb(ip):
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        r = requests.get(url, headers=headers, params=params, timeout=10)
        return r.json()
    except:
        return {}

def calculate_threat_score(vt_data, abuse_data, shodan_data):
    score = 0
    try:
        stats = vt_data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        score += min(malicious * 5, 50)
    except:
        pass
    try:
        abuse_score = abuse_data["data"]["abuseConfidenceScore"]
        score += int(abuse_score * 0.3)
    except:
        pass
    try:
        if "error" not in shodan_data:
            vulns = shodan_data.get("vulns", {})
            score += min(len(vulns) * 5, 20)
    except:
        pass
    return min(score, 100)

def threat_color(score):
    if score >= 70:
        return "bold red"
    elif score >= 40:
        return "bold yellow"
    else:
        return "bold green"

def display_results(ip, geo, shodan_data, vt_data, abuse_data, score):
    console.print(f"\n[bold cyan][ SCANNING: {ip} ][/bold cyan]\n")

    # Geo Table
    geo_table = Table(title="GEOLOCATION", box=box.SIMPLE_HEAVY, style="cyan")
    geo_table.add_column("Field", style="bold yellow")
    geo_table.add_column("Value", style="white")
    geo_table.add_row("Country", geo.get("country", "Unknown"))
    geo_table.add_row("City", geo.get("city", "Unknown"))
    geo_table.add_row("ISP", geo.get("isp", "Unknown"))
    geo_table.add_row("Region", geo.get("regionName", "Unknown"))
    geo_table.add_row("Latitude", str(geo.get("lat", "Unknown")))
    geo_table.add_row("Longitude", str(geo.get("lon", "Unknown")))
    console.print(geo_table)

    # Shodan Table
    if "error" not in shodan_data:
        shodan_table = Table(title="SHODAN INTELLIGENCE", box=box.SIMPLE_HEAVY, style="cyan")
        shodan_table.add_column("Field", style="bold yellow")
        shodan_table.add_column("Value", style="white")
        shodan_table.add_row("Hostnames", ", ".join(shodan_data.get("hostnames", [])) or "None")
        shodan_table.add_row("Open Ports", ", ".join(map(str, shodan_data.get("ports", []))) or "None")
        shodan_table.add_row("OS", shodan_data.get("os", "Unknown") or "Unknown")
        shodan_table.add_row("Org", shodan_data.get("org", "Unknown"))
        vulns = list(shodan_data.get("vulns", {}).keys())
        shodan_table.add_row("Vulnerabilities", ", ".join(vulns[:5]) if vulns else "None found")
        console.print(shodan_table)
    else:
        console.print(f"[yellow]Shodan: {shodan_data['error']}[/yellow]")

    # VirusTotal Table
    vt_table = Table(title="VIRUSTOTAL SCAN", box=box.SIMPLE_HEAVY, style="cyan")
    vt_table.add_column("Engine Result", style="bold yellow")
    vt_table.add_column("Count", style="white")
    try:
        stats = vt_data["data"]["attributes"]["last_analysis_stats"]
        vt_table.add_row("[red]Malicious[/red]", str(stats.get("malicious", 0)))
        vt_table.add_row("[yellow]Suspicious[/yellow]", str(stats.get("suspicious", 0)))
        vt_table.add_row("[green]Clean[/green]", str(stats.get("harmless", 0)))
        vt_table.add_row("Undetected", str(stats.get("undetected", 0)))
    except:
        vt_table.add_row("Status", "No data available")
    console.print(vt_table)

    # AbuseIPDB
    abuse_table = Table(title="ABUSEIPDB REPORT", box=box.SIMPLE_HEAVY, style="cyan")
    abuse_table.add_column("Field", style="bold yellow")
    abuse_table.add_column("Value", style="white")
    try:
        d = abuse_data["data"]
        abuse_table.add_row("Abuse Score", f"{d['abuseConfidenceScore']}%")
        abuse_table.add_row("Total Reports", str(d["totalReports"]))
        abuse_table.add_row("Last Reported", str(d.get("lastReportedAt", "Never")))
        abuse_table.add_row("Domain", str(d.get("domain", "Unknown")))
    except:
        abuse_table.add_row("Status", "No data available")
    console.print(abuse_table)

    # Final Threat Score
    color = threat_color(score)
    label = "CRITICAL THREAT" if score >= 70 else "MODERATE RISK" if score >= 40 else "LOW RISK"
    console.print(Panel(
        f"[{color}]THREAT SCORE: {score}/100\nSTATUS: {label}[/{color}]",
        title="[bold white]FINAL VERDICT[/bold white]",
        style=color
    ))

def main():
    banner()
    if len(sys.argv) < 2:
        ip = console.input("[bold green]Enter IP address to scan: [/bold green]")
    else:
        ip = sys.argv[1]

    console.print(f"\n[yellow]Gathering threat intelligence on {ip}...[/yellow]\n")

    with console.status("[bold green]Checking geolocation..."):
        geo = get_geolocation(ip)

    with console.status("[bold green]Querying Shodan..."):
        shodan_data = check_shodan(ip)

    with console.status("[bold green]Scanning VirusTotal..."):
        vt_data = check_virustotal(ip)

    with console.status("[bold green]Checking AbuseIPDB..."):
        abuse_data = check_abuseipdb(ip)

    score = calculate_threat_score(vt_data, abuse_data, shodan_data)
    display_results(ip, geo, shodan_data, vt_data, abuse_data, score)

    save = console.input("\n[bold yellow]Save report to file? (y/n): [/bold yellow]")
    if save.lower() == "y":
        with open(f"report_{ip}.txt", "w") as f:
            f.write(f"BRAINMAP THREAT REPORT\n")
            f.write(f"IP: {ip}\n")
            f.write(f"Country: {geo.get('country','Unknown')}\n")
            f.write(f"ISP: {geo.get('isp','Unknown')}\n")
            f.write(f"Threat Score: {score}/100\n")
        console.print(f"[green]Report saved as report_{ip}.txt[/green]")

if __name__ == "__main__":
    main()
