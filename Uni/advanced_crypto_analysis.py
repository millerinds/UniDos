
import sys
import math
import zlib

def calculate_entropy(data):
    if not data:
        return 0
    entropy = 0
    from collections import Counter
    counts = Counter(data)
    for x in counts:
        p_x = float(counts[x]) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def known_plaintext_xor_attack(ciphertext, plaintexts):
    print(f"[*] Starting Known Plaintext Attack on first {len(ciphertext)} bytes...")
    
    # Try to match plaintext at the beginning of the file (common for file signatures or headers)
    search_window = min(len(ciphertext), 200)
    
    for pt in plaintexts:
        pt_bytes = pt.encode('utf-8') if isinstance(pt, str) else pt
        print(f"  Checking for plaintext: {pt_bytes}")
        
        for i in range(search_window - len(pt_bytes)):
            # Derive the key assuming ciphertext[i] = plaintext[0] ^ key
            derived_key = ciphertext[i] ^ pt_bytes[0]
            
            # Check if this single-byte key works for the rest of the plaintext
            matches = True
            for j in range(len(pt_bytes)):
                if (ciphertext[i+j] ^ derived_key) != pt_bytes[j]:
                    matches = False
                    break
            
            if matches:
                 print(f"    [+] Found POTENTIAL single-byte XOR key 0x{derived_key:02x} at offset {i} matching '{pt}'")
                 return derived_key

    return None

def try_raw_inflate(data):
    print("[*] Attempting raw zlib inflate at all offsets...")
    # This is slow, so we step by 1 byte but limit window
    limit = min(len(data), 5000)
    
    import zlib
    
    for i in range(limit - 10):
        try:
            # -15 for raw inflate (no header)
            d = zlib.decompressobj(-15)
            decompressed = d.decompress(data[i:])
            if len(decompressed) > 50:
                print(f"    [+] Success! DEFLATE stream found at offset {i}")
                with open(f"inflated_offset_{i}.bin", "wb") as f:
                    f.write(decompressed)
                return True
        except:
            pass
            
        # Also try with zlib header
        try:
            d = zlib.decompressobj() # default wbits includes header check
            decompressed = d.decompress(data[i:])
            if len(decompressed) > 50:
                print(f"    [+] Success! Zlib stream found at offset {i}")
                with open(f"decompressed_offset_{i}.bin", "wb") as f:
                    f.write(decompressed)
                return True
        except:
            pass
            
    print("[-] No valid zlib stream found in the first 5000 bytes.")
    return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 advanced_crypto_analysis.py <file>")
        sys.exit(1)
        
    fpath = sys.argv[1]
    import os
    if not os.path.exists(fpath):
       print(f"File not found: {fpath}")
       sys.exit(1)
       
    with open(fpath, "rb") as f:
        data = f.read()
    
    print(f"[*] Analyzing {fpath} ({len(data)} bytes)")

    # 1. Entropy
    e = calculate_entropy(data)
    print(f"[*] File Entropy: {e:.4f} bits/byte")
    if e > 7.9:
        print("    -> Very High entropy. Likely strong Encryption or optimal Compression.")
    elif e > 7.5:
        print("    -> High entropy. Likely Compressed.")
    else:
        print("    -> Lower entropy. Might be obfuscated text or weak encryption.")

    # 2. Known Plaintext (assuming it's a JS module)
    common_starts = [
        "import ", "const ", "var ", "function", "define(", "v1.2.", 
        "(function(", "\x1f\x8b" # Gzip header
    ]
    known_plaintext_xor_attack(data, common_starts)
    
    # 3. Zlib probe
    try_raw_inflate(data)
