import os

CANARY_DIR = "./canary_files"

canary_files = [
    "000_important_backup.txt",
    "000_critical_data.txt",
    "000_passwords_backup.txt",
    "000_system_config.txt"
]

for name in canary_files:
    path = os.path.join(CANARY_DIR, name)
    with open(path, "w") as f:
        f.write("CANARY FILE - SYSTEM PROTECTED\n" * 100)
    print(f"[+] Deployed: {name}")

print("\n[✓] All canary files deployed successfully!")