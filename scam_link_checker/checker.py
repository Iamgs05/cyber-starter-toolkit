"""Scam Link Checker - flags common warning signs in a URL.
Made by Iamgs (github.com/Iamgs05)

It does NOT open the link. It only reads the text of the URL and
gives a risk score with reasons. Beginner project by a BCA student.
"""
import ipaddress
import sys
from urllib.parse import urlparse

# Words scammers love to put in fake links
BAIT_WORDS = ["verify", "login", "update", "secure", "account", "prize",
              "winner", "free", "gift", "refund", "kyc", "toll", "package",
              "delivery", "unlock", "suspend"]
# Cheap domain endings often used in throwaway scam sites
RISKY_TLDS = [".xyz", ".top", ".click", ".live", ".shop", ".icu", ".buzz", ".info"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"]
BRANDS = ["paypal", "amazon", "apple", "google", "netflix", "sbi", "hdfc", "usps", "fedex"]


def check_url(url):
    """Return (score, reasons). Higher score = more suspicious."""
    if "://" not in url:
        url = "http://" + url
    parts = urlparse(url)
    host = (parts.hostname or "").lower()
    full = url.lower()
    score, reasons = 0, []

    if parts.scheme != "https":
        score += 1; reasons.append("Not HTTPS")
    try:
        ipaddress.ip_address(host)
        score += 3; reasons.append("Uses a raw IP address instead of a name")
    except ValueError:
        pass
    if "@" in parts.netloc:
        score += 3; reasons.append("Has '@' in the address (hides the real site)")
    if any(host.endswith(t) for t in RISKY_TLDS):
        score += 2; reasons.append("Cheap/risky domain ending")
    if host in SHORTENERS:
        score += 2; reasons.append("Link shortener hides the real destination")
    if host.count("-") >= 2:
        score += 1; reasons.append("Many hyphens in the domain")
    if host.count(".") >= 3:
        score += 1; reasons.append("Too many subdomains")
    if host.startswith("xn--") or ".xn--" in host:
        score += 2; reasons.append("Punycode domain (look-alike letters)")
    bait = [w for w in BAIT_WORDS if w in full]
    if bait:
        score += min(len(bait), 3); reasons.append("Bait words: " + ", ".join(bait))
    for b in BRANDS:
        # brand name appears, but the real domain is not brand.com
        if b in full and not (host == b + ".com" or host.endswith("." + b + ".com")):
            score += 2; reasons.append(f"Mentions '{b}' but is not the real {b} site")
            break
    if len(url) > 75:
        score += 1; reasons.append("Very long URL")
    return score, reasons


def verdict(score):
    if score >= 5:
        return "HIGH RISK - do not open"
    if score >= 2:
        return "SUSPICIOUS - be careful"
    return "No obvious red flags (still be careful)"


if __name__ == "__main__":
    links = sys.argv[1:] or [input("Paste a link: ").strip()]
    for link in links:
        s, why = check_url(link)
        print(f"\n{link}\nScore: {s} -> {verdict(s)}")
        for r in why:
            print("  -", r)
