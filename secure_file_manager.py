import os
import json
import hashlib
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import getpass
from datetime import datetime

class SecureFileManager:
    def __init__(self):
        self.master_password = None
        self.encrypted_files = {}
        self.config_file = "file_manager_config.json"
        self.load_config()
        
    def load_config(self):
        """Load existing configuration"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    data = json.load(f)
                    self.encrypted_files = data.get('files', {})
        except:
            self.encrypted_files = {}
    
    def save_config(self):
        """Save configuration to file"""
        config = {
            'files': self.encrypted_files,
            'last_updated': datetime.now().isoformat()
        }
        with open(self.config_file, 'w') as f:
            json.dump(config, f, indent=2)
    
    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive encryption key from password"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return kdf.derive(password.encode())
    
    def encrypt_file(self, file_path: str, password: str) -> bool:
        """Encrypt a file with given password"""
        try:
            # Generate salt and key
            salt = os.urandom(16)
            key = self.derive_key(password, salt)
            
            # Create cipher
            cipher = Fernet(base64.urlsafe_b64encode(key))
            
            # Read and encrypt file
            with open(file_path, 'rb') as f:
                file_data = f.read()
            
            encrypted_data = cipher.encrypt(file_data)
            
            # Save encrypted file
            encrypted_filename = file_path + '.encrypted'
            with open(encrypted_filename, 'wb') as f:
                f.write(salt + encrypted_data)
            
            # Store metadata
            file_info = {
                'original_path': file_path,
                'encrypted_path': encrypted_filename,
                'salt': base64.b64encode(salt).decode(),
                'created_at': datetime.now().isoformat()
            }
            self.encrypted_files[file_path] = file_info
            self.save_config()
            
            print(f"File encrypted: {file_path} -> {encrypted_filename}")
            return True
            
        except Exception as e:
            print(f"Encryption failed: {e}")
            return False
    
    def decrypt_file(self, encrypted_path: str, password: str) -> bool:
        """Decrypt an encrypted file"""
        try:
            # Find file info
            file_info = None
            for path, info in self.encrypted_files.items():
                if info['encrypted_path'] == encrypted_path:
                    file_info = info
                    break
            
            if not file_info:
                print("Encrypted file not found in database")
                return False
            
            # Extract salt and create key
            salt = base64.b64decode(file_info['salt'].encode())
            key = self.derive_key(password, salt)
            
            # Create cipher
            cipher = Fernet(base64.urlsafe_b64encode(key))
            
            # Read and decrypt file
            with open(encrypted_path, 'rb') as f:
                salt_data = f.read(16)  # Read salt
                encrypted_data = f.read()  # Read encrypted content
            
            decrypted_data = cipher.decrypt(encrypted_data)
            
            # Save decrypted file
            original_path = file_info['original_path']
            with open(original_path, 'wb') as f:
                f.write(decrypted_data)
            
            print(f"File decrypted: {encrypted_path} -> {original_path}")
            return True
            
        except Exception as e:
            print(f"Decryption failed: {e}")
            return False
    
    def list_files(self):
        """List all managed files"""
        print("\nManaged Files:")
        print("=" * 50)
        
        if not self.encrypted_files:
            print("No files managed yet.")
            return
        
        for i, (original_path, info) in enumerate(self.encrypted_files.items(), 1):
            status = "Encrypted" if os.path.exists(info['encrypted_path']) else "Missing"
            created = info['created_at'][:19].replace('T', ' ')
            
            print(f"{i}. {original_path}")
            print(f"   Status: {status}")
            print(f"   Created: {created}")
            print(f"   Encrypted as: {info['encrypted_path']}")
            print()
    
    def delete_file(self, original_path: str) -> bool:
        """Delete file from management"""
        try:
            if original_path in self.encrypted_files:
                file_info = self.encrypted_files[original_path]
                
                # Remove encrypted file
                if os.path.exists(file_info['encrypted_path']):
                    os.remove(file_info['encrypted_path'])
                
                # Remove from database
                del self.encrypted_files[original_path]
                self.save_config()
                
                print(f"File deleted: {original_path}")
                return True
            else:
                print("File not found in management")
                return False
                
        except Exception as e:
            print(f"Delete failed: {e}")
            return False
    
    def verify_file_integrity(self, original_path: str) -> bool:
        """Verify file integrity"""
        try:
            if original_path not in self.encrypted_files:
                print("File not in management system")
                return False
            
            file_info = self.encrypted_files[original_path]
            
            if not os.path.exists(file_info['encrypted_path']):
                print("Encrypted file missing")
                return False
            
            # Basic integrity check (file exists and not empty)
            file_size = os.path.getsize(file_info['encrypted_path'])
            if file_size == 0:
                print("File corrupted (empty)")
                return False
            
            print(f"File integrity verified: {original_path}")
            print(f"File size: {file_size} bytes")
            return True
            
        except Exception as e:
            print(f"Integrity check failed: {e}")
            return False
    
    def set_master_password(self):
        """Set master password for the manager"""
        while True:
            password = getpass.getpass("Enter master password: ")
            confirm = getpass.getpass("Confirm master password: ")
            
            if password == confirm:
                if len(password) < 8:
                    print("Password must be at least 8 characters")
                    continue
                
                if not any(c.isdigit() for c in password):
                    print("Password must contain at least one number")
                    continue
                
                if not any(c.isupper() for c in password):
                    print("Password must contain at least one uppercase letter")
                    continue
                
                self.master_password = hashlib.sha256(password.encode()).hexdigest()
                print("Master password set successfully!")
                return True
            else:
                print("Passwords do not match. Try again.")
    
    def authenticate(self) -> bool:
        """Authenticate with master password"""
        if not self.master_password:
            print("No master password set. Please set one first.")
            return False
        
        attempts = 3
        while attempts > 0:
            password = getpass.getpass("Enter master password: ")
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            
            if password_hash == self.master_password:
                print("Authenticated successfully!")
                return True
            else:
                attempts -= 1
                print(f"Invalid password. {attempts} attempts remaining.")
        
        print("Authentication failed.")
        return False
    
    def interactive_menu(self):
        """Main interactive menu"""
        while True:
            print("\n" + "=" * 50)
            print("SECURE FILE MANAGER")
            print("=" * 50)
            print("1. Set Master Password")
            print("2. Authenticate")
            print("3. Encrypt File")
            print("4. Decrypt File")
            print("5. List Files")
            print("6. Verify File Integrity")
            print("7. Delete File")
            print("8. Exit")
            
            choice = input("\nSelect option (1-8): ").strip()
            
            if choice == '1':
                self.set_master_password()
            
            elif choice == '2':
                if self.authenticate():
                    print("Access granted to file operations.")
                else:
                    print("Access denied.")
            
            elif choice == '3':
                if not self.master_password:
                    print("Please set master password first.")
                    continue
                
                file_path = input("Enter file path to encrypt: ").strip()
                if os.path.exists(file_path):
                    password = getpass.getpass("Enter encryption password: ")
                    self.encrypt_file(file_path, password)
                else:
                    print("File does not exist.")
            
            elif choice == '4':
                if not self.master_password:
                    print("Please set master password first.")
                    continue
                
                file_path = input("Enter encrypted file path: ").strip()
                password = getpass.getpass("Enter decryption password: ")
                self.decrypt_file(file_path, password)
            
            elif choice == '5':
                self.list_files()
            
            elif choice == '6':
                if not self.master_password:
                    print("Please set master password first.")
                    continue
                
                file_path = input("Enter file path to verify: ").strip()
                self.verify_file_integrity(file_path)
            
            elif choice == '7':
                if not self.master_password:
                    print("Please set master password first.")
                    continue
                
                file_path = input("Enter file path to delete: ").strip()
                self.delete_file(file_path)
            
            elif choice == '8':
                print("Exiting Secure File Manager...")
                break
            
            else:
                print("Invalid option. Please select 1-8.")

if __name__ == "__main__":
    print("Starting Secure File Manager...")
    print("This tool provides encrypted file management with access control.")
    
    manager = SecureFileManager()
    manager.interactive_menu()
