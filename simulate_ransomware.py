import os
import time

TARGET = "./test_targets"

print("[*] Creating dummy files...")
for i in range(20):
    fpath = os.path.join(TARGET, f"document_{i}.txt")
    with open(fpath, "w") as f:
        f.write(f"Important document {i}\n" * 100)

print("[*] Dummy files created!")
print("[*] Starting ransomware simulation in 3 seconds...")
time.sleep(3)

files = [f for f in os.listdir(TARGET) if os.path.isfile(os.path.join(TARGET, f))]

for fname in files:
    fpath = os.path.join(TARGET, fname)
    new_path = fpath + ".locked"
    
    # Write encrypted content
    with open(fpath, "wb") as f:
        f.write(os.urandom(4096))
    
    time.sleep(0.1)  # File properly close hone do
    
    # Ab rename karo
    os.rename(fpath, new_path)
    print(f"[*] Encrypted: {fname} → {fname}.locked")
    time.sleep(0.3)

print("\n[!] Simulation Complete!")