"""Turn a CVE record into plain English that a non-security reader can follow.

Everything here is rule-based and offline: the CVE description, its CWE weakness
IDs and the CVSS vector are mapped to a short title, a one-paragraph summary,
"who can attack" and "how to fix". Nothing is invented: if no rule fits, the text
says so in general terms and the original NVD description is still shown.
"""
import re

# Impact categories, checked in order (first match wins).
# (key, regex on description, CWE ids, short title, what it means in plain English)
CATEGORIES = [
    ("backdoor", r"backdoor|malicious code was (?:added|inserted)|trojan", {"CWE-506", "CWE-912"},
     "Hidden backdoor",
     "This version contains a hidden backdoor. An attacker can use it to get into the server "
     "and run their own commands, which usually means full control of the machine."),
    ("rce", r"execut\w* arbitrary (?:code|commands)|remote code execution|code execution|"
            r"arbitrary (?:os |shell )?command|command injection|run arbitrary", {"CWE-78", "CWE-77", "CWE-94", "CWE-95"},
     "Attackers can run their own commands",
     "An attacker can make the server run code or commands of their choosing. In practice this can "
     "mean taking over the service, stealing its data, or using it to attack the rest of the network."),
    ("auth_bypass", r"bypass\w* (?:the )?authenticat|authentication bypass|without authenticat\w* .{0,40}(?:access|login)|"
                    r"unauthenticated access", {"CWE-287", "CWE-306", "CWE-288", "CWE-290"},
     "Login can be bypassed",
     "An attacker can get past the login check and use features that should require a password."),
    ("privesc", r"privilege escalation|escalate privileges|gain (?:root|elevated|administrator) privileges|"
                r"gain privileges", {"CWE-269", "CWE-250", "CWE-266"},
     "Attackers can gain higher privileges",
     "Someone with limited access can raise their permissions, up to administrator or root."),
    ("sqli", r"sql injection|execute arbitrary sql", {"CWE-89"},
     "Database can be manipulated (SQL injection)",
     "An attacker can send crafted input that the application passes to its database. They may read, "
     "change or delete stored data such as user accounts."),
    ("traversal", r"path traversal|directory traversal|\.\./|read arbitrary files|outside (?:of )?the (?:document )?root|"
                  r"map urls? to files outside", {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
     "Attackers can read files they shouldn't",
     "An attacker can trick the service into handing over files from the server, such as configuration "
     "files or passwords, that were never meant to be public."),
    ("xxe", r"xml external entit|xxe", {"CWE-611"},
     "Unsafe XML handling (XXE)",
     "Specially crafted XML can make the service read internal files or contact other systems."),
    ("ssrf", r"server-side request forgery|ssrf", {"CWE-918"},
     "Server can be tricked into making requests (SSRF)",
     "An attacker can make the server send requests to internal systems that are normally unreachable "
     "from outside."),
    ("deserialization", r"deserializ", {"CWE-502"},
     "Unsafe handling of incoming objects",
     "The service trusts data objects sent to it. Attackers can abuse this, often to run their own code."),
    ("memory", r"buffer overflow|heap overflow|stack overflow|out-of-bounds write|use-after-free|"
               r"memory corruption|double free|integer overflow", {"CWE-119", "CWE-120", "CWE-121", "CWE-122",
                                                                    "CWE-787", "CWE-416", "CWE-415", "CWE-190"},
     "Memory corruption bug",
     "A programming error lets an attacker overwrite memory inside the program. Depending on the case "
     "this crashes the service or lets the attacker run code."),
    ("xss", r"cross-site scripting|\bxss\b|inject arbitrary web script", {"CWE-79", "CWE-80"},
     "Malicious scripts can be injected into web pages (XSS)",
     "An attacker can plant script code that runs in other users' browsers when they visit a page. "
     "This can steal their session and let the attacker act as them."),
    ("csrf", r"cross-site request forgery|csrf", {"CWE-352"},
     "Users can be tricked into unwanted actions (CSRF)",
     "If a logged-in user opens a malicious link, the attacker can make the application perform actions "
     "in that user's name."),
    ("open_redirect", r"open redirect|redirect users to arbitrary", {"CWE-601"},
     "Links can redirect to malicious sites",
     "Attackers can craft links on this trusted site that forward visitors to a phishing or malware page."),
    ("enum", r"enumerat\w* (?:valid )?(?:user|account)|determine (?:whether|if) .{0,30}(?:user|account)",
     {"CWE-203", "CWE-204"},
     "Attackers can discover valid usernames",
     "The service answers differently for real and fake accounts, so an attacker can build a list of valid "
     "usernames to use in password-guessing attacks."),
    ("crypto", r"weak (?:cipher|encryption|algorithm)|man-in-the-middle|downgrade|plaintext|cleartext|"
               r"predictable|insufficient entropy|cbc mode", {"CWE-326", "CWE-327", "CWE-319", "CWE-330", "CWE-310"},
     "Weak or breakable encryption",
     "Encrypted traffic or secrets are weaker than they should be. Someone who can watch the network may "
     "be able to read or tamper with data."),
    ("info", r"information disclosure|obtain sensitive information|disclos\w* .{0,40}(?:memory|information|data)|"
             r"read (?:sensitive|private) |leak\w* (?:of )?(?:sensitive|information|data|credential|password)", {"CWE-200", "CWE-209", "CWE-532", "CWE-215", "CWE-538"},
     "Sensitive information can leak",
     "The service can reveal information that should stay private, such as internal details, memory "
     "contents or user data."),
    ("dos", r"denial of service|\bdos\b|crash|resource consumption|infinite loop|cpu consumption|memory leak|\bhangs?\b",
     {"CWE-400", "CWE-770", "CWE-835", "CWE-404", "CWE-476", "CWE-674"},
     "Service can be crashed or slowed down",
     "An attacker can crash the service or make it unresponsive, causing an outage for legitimate users."),
    ("perm", r"incorrect (?:default )?permissions|insecure permissions|world-writable|access control",
     {"CWE-276", "CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-732"},
     "Weak access control",
     "Some resources are not protected as they should be, so people can reach data or actions they "
     "are not allowed to."),
]

GENERIC = ("other", "Security weakness",
           "This version has a published security weakness. Read the technical description below for details.")


def cwes_of(cve):
    out = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def classify(description, cwes):
    text = (description or "").lower()
    for key, rx, cwe_set, title, plain in CATEGORIES:
        if re.search(rx, text):
            return key, title, plain
    for key, rx, cwe_set, title, plain in CATEGORIES:
        if cwe_set & set(cwes):
            return key, title, plain
    return GENERIC


def parse_vector(vector):
    """'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/...' -> {'AV': 'N', ...}. Handles v2 'AV:N/Au:N/...' too."""
    out = {}
    for part in (vector or "").split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k] = v
    return out


def who_can_attack(vector):
    v = parse_vector(vector)
    if not v:
        return "Not stated by NVD."
    av = v.get("AV")
    pr = v.get("PR") or {"N": "N", "S": "L", "M": "L"}.get(v.get("Au", ""), "")
    ui = v.get("UI")
    where = {
        "N": "Anyone who can reach this port over the network",
        "A": "Someone on the same local network",
        "L": "Someone who already has access to the machine",
        "P": "Someone with physical access to the device",
    }.get(av, "An attacker")
    login = {"N": ", with no login needed", "L": ", using an ordinary user account",
             "H": ", but only with an administrator account"}.get(pr, "")
    click = " A user has to be tricked into clicking or opening something first." if ui == "R" else ""
    return f"{where}{login}.{click}"


def how_to_fix(product, match_type, match_detail, backport):
    name = product or "this software"
    fix = ""
    ee = re.search(r"< ([^\s,]+)", match_detail or "")
    ei = re.search(r"<= ([^\s,]+)", match_detail or "")
    if ee:
        fix = f"Upgrade {name} to version {ee.group(1)} or later."
    elif ei:
        fix = f"Upgrade {name} to a version newer than {ei.group(1)}."
    else:
        fix = f"Upgrade {name} to the latest supported version from the vendor."
    if backport:
        fix += (" This server runs a Linux distribution package, so first install the distribution's security "
                "updates (for example apt upgrade) and check the package changelog. The fix may already be included "
                "even though the version number did not change.")
    return fix


def explain(cve, product, version, match_type, match_detail, backport, msf_modules, description):
    cwes = cwes_of(cve)
    key, short, plain = classify(description, cwes)
    vector = ""
    metrics = cve.get("metrics", {}) or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if metrics.get(k):
            m = next((x for x in metrics[k] if x.get("type") == "Primary"), metrics[k][0])
            vector = m.get("cvssData", {}).get("vectorString", "")
            break
    # Best available human name: CISA KEV name > Metasploit module name > generated
    known_as = cve.get("cisaVulnerabilityName") or (msf_modules[0]["name"] if msf_modules else "")
    title = f"{product} {version}: {short}".strip()
    return {
        "category": key,
        "title": title,
        "known_as": known_as,
        "summary": plain,
        "who_can_attack": who_can_attack(vector),
        "how_to_fix": how_to_fix(product, match_type, match_detail, backport),
        "cwes": cwes,
        "cvss_vector": vector,
    }
