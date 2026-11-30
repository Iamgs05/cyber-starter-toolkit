"""Password Strength Checker - scores a password and explains why.
Made by Iamgs (github.com/Iamgs05)

The password is never saved or sent anywhere. Uses getpass so it
does not show on screen.
"""
import getpass
import math
import string

COMMON = {"123456", "password", "12345678", "qwerty", "111111", "iloveyou",
          "admin", "welcome", "abc123", "india123", "password1"}


def entropy_bits(pw):
    """Rough guess of how hard it is to brute force (in bits)."""
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(c in string.punctuation for c in pw): pool += len(string.punctuation)
    return len(pw) * math.log2(pool) if pool else 0


def check_password(pw):
    tips = []
    if pw.lower() in COMMON:
        return "VERY WEAK", 0, ["This is one of the most common passwords"]
    if len(pw) < 12: tips.append("Use at least 12 characters")
    if not any(c.isupper() for c in pw): tips.append("Add an UPPERCASE letter")
    if not any(c.isdigit() for c in pw): tips.append("Add a number")
    if not any(c in string.punctuation for c in pw): tips.append("Add a symbol like ! @ #")
    if len(set(pw)) < len(pw) / 2: tips.append("Too many repeated characters")
    bits = entropy_bits(pw)
    if bits < 40: label = "WEAK"
    elif bits < 60: label = "OKAY"
    elif bits < 80: label = "STRONG"
    else: label = "VERY STRONG"
    return label, round(bits), tips


if __name__ == "__main__":
    pw = getpass.getpass("Type a password to test (hidden): ")
    label, bits, tips = check_password(pw)
    print(f"Strength: {label} (~{bits} bits)")
    for t in tips:
        print("  tip:", t)
