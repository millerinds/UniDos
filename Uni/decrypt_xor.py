
import sys

def decrypt_xor(file_path):
    try:
        with open(file_path, 'rb') as f:
            # Read first 1024 bytes for testing
            header = f.read(1024)
            
        print(f"Read {len(header)} bytes from {file_path}")
        
        # GZIP magic bytes: 0x1F 0x8B
        target_header = b'\x1f\x8b'
        
        for key in range(256):
            # XOR the header
            decrypted_header = bytes([b ^ key for b in header])
            
            if decrypted_header.startswith(target_header):
                print(f"Found potential key: {key} (0x{key:02x})")
                
                # Decrypt the whole file
                with open(file_path, 'rb') as f:
                    data = f.read()
                
                decrypted_data = bytes([b ^ key for b in data])
                
                out_filename = f"{file_path}.decrypted.gz"
                with open(out_filename, 'wb') as out_f:
                    out_f.write(decrypted_data)
                
                print(f"Decrypted file saved to: {out_filename}")
                return True
                
        print("No single-byte XOR key found that results in a GZIP header.")
        return False

    except Exception as e:
        print(f"Error: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 decrypt_xor.py <file_path>")
        sys.exit(1)
        
    decrypt_xor(sys.argv[1])
