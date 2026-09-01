import dns.resolver, requests, concurrent.futures, argparse, json
from pathlib import Path
from bs4 import BeautifulSoup

argparser = argparse.ArgumentParser(prog="Subdomain enumerator", description="Submit a domain and wordlist and check the domain for existing subdomains.")

argparser.add_argument("-w", "--wordlist", required=True, help="List of subdomains (accepted extensions: .txt)")
argparser.add_argument("-d", "--domain", help="Domain to enumerate", required=True)
argparser.add_argument("-t", "--threads", help="Amount of threads", type=int, default=20)

args = argparser.parse_args()

WORDLIST = args.wordlist
DOMAIN = args.domain
THREADS = args.threads

PROJECT_DIR = Path(__file__).resolve().parent

with (PROJECT_DIR / "fingerprint.json").open("r", encoding="utf-8") as file:
    FINGERPRINTS = json.load(file)

with open(WORDLIST, 'r', encoding="utf-8") as file:
    content = file.read()
    subdomains = content.splitlines()
    
    
print("-" * (len(DOMAIN) +32 ))
print(f"## Checking {DOMAIN} for subdomains! ## ")   
print("-" * (len(DOMAIN) +32 ))

STATUS_DESCRIPTIONS = {
    200: "OK",
    301: "Moved Permanently",
    302: "Found",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    429: "Too Many Requests",
    500: "Internal Server Error",
    503: "Service Unavailable",
    522: "Connection Timed Out",
}

def fingerprint(response, result):

    # Header Signature checking
    
    for header, signatures in FINGERPRINTS["headers"].items():
                    
        response_header = response.headers.get(header, None)
                        
        if not response_header:
            continue
        
        for signature in signatures:
            if response_header.lower() in signature.lower():
                result['technologies'].add(signatures[signature])
    
    # HTML Signature checking
    
    html = response.text.lower()
        
    for signature, technology in FINGERPRINTS['html'].items():
        
        if signature.lower() in html:
            result['technologies'].add(technology)
            
            print(f"FOUND {technology} in HTML!")

    lowercase_cookies = [item.lower() for item in response.cookies.keys()]
    
    # Cookie Signature checking
    
    for signature, technology in FINGERPRINTS["cookies"].items():
        if signature.lower() in lowercase_cookies:
            result['technologies'].add(technology)
        

def test_subdomain(sub):
    response = None
    try:
        target = f"{sub}.{DOMAIN}"
        answer = dns.resolver.resolve(target, "A")

        result = {
            "subdomain": target,
            "type": answer.rdtype.name,
            "ips": [record.address for record in answer],
            "status_code": None,
            "title": None,
            "Content-Length": None,
            "redirect_url": None,
            "technologies": set()        
        }
        
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout) as E: 
        print("DNS Error:", E)
        return
    
    # http probing
    
    for scheme in ['https', 'http']:
        try:
            response = requests.get(f"{scheme}://{target}", timeout=2, allow_redirects=False)
            break
        
        except requests.RequestException:
            continue
    
    if response is None:
        return
    
    try:
    
        result["status_code"] = response.status_code
        result["Content-Length"] = len(response.content)
        
        content_type = response.headers.get("Content-Type", "")

        if "text/html" in content_type:
            soup = BeautifulSoup(response.text, "html.parser")
            if soup.title and soup.title.string:
                result["title"] = soup.title.string.strip()
        
        if response.is_redirect:
            result["redirect_url"] = response.headers.get("Location")
        
        fingerprint(response, result)
        print('\n\n' + "#" * 25 + '\n\n')
        print("DNS")
        print("-" * 10)
        print(f"{'Subdomain':<15}: {result['subdomain']}")
        print(f"{'Record Type':<15}: {result['type']}")
        print(f"{'IPs':<15}: {', '.join(result['ips'])}")

        print("\nHTTP")
        print("-" * 10)
        print(f"{'Status':<15}: {result['status_code']}")
        print(f"{'Title':<15}: {result['title'] or 'None'}")
        print(f"{'Length':<15}: {result['Content-Length']}")
        print(f"{'Redirect':<15}: {result['redirect_url'] or 'None'}")

        print("\nFINGERPRINT")
        print("-" * 10)
        print(
            f"{'Technologies':<15}: "
            f"{', '.join(sorted(result['technologies'])) or 'None'}"
        )

    except requests.RequestException as E:
        print("Error", E)
        return 

with concurrent.futures.ThreadPoolExecutor(max_workers=THREADS) as executor:
    executor.map(test_subdomain, subdomains)
