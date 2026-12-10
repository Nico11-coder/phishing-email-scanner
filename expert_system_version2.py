# Phishing Email Scanner - a rule based system - Version 2
print("=== Phishing Email Scanner ===")

# Questions: (fact, question)
questions = [
    ("asks_link", "Is the email asking to open a link?"),
    ("free_email", "Is the sender's address free, like Gmail or Outlook, but claiming to be a company?"),
    ("name_mismatch", "Is the name different from the email address?"),
    ("first_contact", "Is this the first email from this sender?"),
    ("in_spam", "Has it arrived in the spam folder?"),
    ("account_problem", "Does it mention problems with your account?"),
    ("asks_verify", "Is it asking to verify your details?"),
    ("bank_changed", "Does it say the bank details have changed?"),
    ("unknown_invoice", "Is it about an invoice you don't recognise?"),
    ("asks_download", "Is it asking to download an app?"),
    ("fake_parcel", "Is it about a parcel you didn't expect?"),
    ("fake_it", "Does it claim to be from an IT department asking you to reset credentials?"),
    ("hmrc_refund", "Does it claim to be from HMRC offering a tax refund?"),
    ("known_sender", "Have you received other emails from this exact sender?"),
    ("expected", "Was this email expected, e.g. you reset your password?"),
    ("unknown_phone", "Is it asking you to phone a number you don't recognise?"),
    ("urgent", "Does it pressure you to act quickly, e.g. 'within 24 hours'?"),
    ("asks_password", "Does it ask you to type in your password or card details?"),
    ]

# Knowledge base: production rules
rules = [
    # Group A: is the sender suspicious?
    {"name": "Rule 1", "if": ["free_email"], "then": "suspicious_sender"},
    {"name": "Rule 2", "if": ["name_mismatch"], "then": "suspicious_sender"},
    {"name": "Rule 3", "if": ["suspicious_sender", "asks_link"], "then": "suspicious"},
    {"name": "Rule 4", "if": ["suspicious_sender", "first_contact"], "then": "suspicious"},
    {"name": "Rule 5", "if": ["in_spam", "asks_link"], "then": "suspicious"},
    # Group B: what does the email want?
    {"name": "Rule 6", "if": ["account_problem", "asks_verify"], "then": "credential_theft"},
    {"name": "Rule 7", "if": ["fake_it"], "then": "credential_theft"},
    {"name": "Rule 8", "if": ["bank_changed"], "then": "payment_fraud"},
    {"name": "Rule 9", "if": ["unknown_invoice", "asks_link"], "then": "payment_fraud"},
    {"name": "Rule 10", "if": ["asks_download", "first_contact"], "then": "malware_risk"},
    # Group C: verdict
    {"name": "Rule 11", "if": ["suspicious", "credential_theft"], "then": "likely_phishing"},
    {"name": "Rule 12", "if": ["credential_theft", "first_contact"], "then": "likely_phishing"},
    {"name": "Rule 13", "if": ["payment_fraud", "suspicious_sender"], "then": "likely_phishing"},
    {"name": "Rule 14", "if": ["payment_fraud", "first_contact"], "then": "likely_phishing"},
    {"name": "Rule 15", "if": ["malware_risk", "suspicious"], "then": "likely_phishing"},
    {"name": "Rule 16", "if": ["fake_parcel", "asks_link"], "then": "likely_phishing"},
    {"name": "Rule 17", "if": ["hmrc_refund"], "then": "likely_phishing"},
    # Group D: genuine emails
    {"name": "Rule 18", "if": ["known_sender", "expected"], "then": "genuine"},
    {"name": "Rule 19", "if": ["known_sender"], "then": "probably_genuine"},
    {"name": "Rule 20", "if": ["expected", "asks_link"], "then": "probably_genuine"},
    # Added in version 2 after testing (Tests 12-15)
    {"name": "Rule 21", "if": ["account_problem", "unknown_phone"], "then": "likely_phishing"},
    {"name": "Rule 22", "if": ["known_sender", "asks_download"], "then": "suspicious"},
    {"name": "Rule 23", "if": ["urgent", "suspicious"], "then": "likely_phishing"},
    {"name": "Rule 24", "if": ["asks_password"], "then": "likely_phishing"},
]
   
# Ask a yes/no question and return True for "yes" or "y"
def ask(question):
    answer = input(question + " (yes/no): ").strip().lower()
    return answer in ("yes", "y")

# Collect facts from the user
facts = set()
for fact, question in questions:
    if ask(question):
        facts.add(fact)

# Inference engine: forward chaining
fired = []
changed = True
while changed:
    changed = False
    for rule in rules:
        if all(c in facts for c in rule["if"]) and rule["then"] not in facts:
            facts.add(rule["then"])
            fired.append(rule)
            changed = True

# Verdict: most dangerous first (conflict resolution)
print()
if "likely_phishing" in facts:
    print("VERDICT: Likely phishing. Do not click or reply. Report it to report@phishing.gov.uk and delete it.")
elif "malware_risk" in facts:
    print("VERDICT: Do not download anything and delete the email.")
elif "suspicious" in facts:
    print("VERDICT: Suspicious. Don't use the links; check on the official website.")
elif "genuine" in facts:
    print("VERDICT: This looks genuine.")
elif "probably_genuine" in facts:
    print("VERDICT: Probably genuine, but check if unsure.")
else:
    print("VERDICT: No strong warning signs, but stay cautious.")

# Explanation facility: show the user which rules fired and why
print("\nWhy? The following rules fired:")
if fired:
    for rule in fired:
        print("  " + rule["name"] + ": IF " + " AND ".join(rule["if"]) + " THEN " + rule["then"])
else:
    print("  No rules fired.")
