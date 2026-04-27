import os
import sys
import threading
import time
from crypto import CryptoManager
from network import NetworkManager
from logger import AuditLogger
from gui import SecureChatGUI
from config import Config, get_local_ip

class SecureChatApp:
    """Main application class coordinating all components"""
    
    def __init__(self):
        self.crypto = CryptoManager()
        self.logger = AuditLogger()
        self.network = None
        self.gui = None
        self.key_exchange_complete = False
        self.is_server = True  # Will be determined during connection
    
    def start(self):
        """Start the application"""
        # Create logs directory if it doesn't exist
        if not os.path.exists(Config.LOG_DIR):
            os.makedirs(Config.LOG_DIR)
        
        # Start GUI
        self.gui = SecureChatGUI(
            on_send_message=self.send_message,
            on_connect=self.establish_connection,
            on_disconnect=self.disconnect,
            on_config_change=self.config_changed
        )
        
        self.gui.run()
    
    def establish_connection(self, my_ip, my_port, peer_ip, peer_port):
        """Establish secure connection with ECDH key exchange"""
        try:
            # Try to connect as client first
            self.network = NetworkManager(my_ip, my_port, peer_ip, peer_port)
            
            # Start server in background
            if not self.network.start_server():
                return False
            
            # Try to connect to peer
            connected = False
            for _ in range(5):  # Try for 5 seconds
                if self.network.connect_to_peer():
                    connected = True
                    self.is_server = False
                    break
                
                # Also check for incoming connection
                if self.network.accept_connection():
                    connected = True
                    self.is_server = True
                    break
                
                time.sleep(1)
            
            if not connected:
                return False
            
            # Perform ECDH key exchange
            return self.perform_key_exchange()
        
        except Exception as e:
            print(f"Connection error: {e}")
            return False
    
    def perform_key_exchange(self):
        """Perform ECDH key exchange with peer"""
        try:
            # Generate our key pair
            self.crypto.generate_ecdh_keypair()
            my_public_key = self.crypto.get_public_key_bytes()
            
            # Send our public key
            self.network.send_packet(my_public_key)
            
            # Receive peer's public key
            peer_public_key = self.network.receive_packet()
            if not peer_public_key or len(peer_public_key) != 65:
                return False
            
            # Load peer's public key
            self.crypto.load_peer_public_key(peer_public_key)
            
            # Compute shared secret
            self.crypto.compute_shared_secret()
            
            # Derive AES and HMAC keys
            self.crypto.derive_keys_from_secret()
            
            self.key_exchange_complete = True
            
            # Start receiving messages
            self.network.start_receiving(self.on_message_received)
            
            self.gui.add_system_message(f"ECDH key exchange completed using P-256 curve")
            self.gui.add_system_message(f"HKDF derived AES-256 and HMAC-SHA256 keys")
            
            return True
        
        except Exception as e:
            print(f"Key exchange error: {e}")
            return False
    
    def send_message(self, plaintext):
        """Send an encrypted message"""
        if not self.key_exchange_complete or not self.network:
            return False
        
        try:
            # Build encrypted packet
            packet, iv, ciphertext, gcm_tag, hmac_value = self.crypto.build_packet(plaintext)
            
            # Send packet
            if self.network.send_packet(packet):
                # Log the sent message
                self.logger.log_send(
                    plaintext=plaintext,
                    aes_key=self.crypto.aes_key,
                    hmac_key=self.crypto.hmac_key,
                    iv=iv,
                    ciphertext=ciphertext,
                    gcm_tag=gcm_tag,
                    hmac_value=hmac_value
                )
                return True
            
            return False
        
        except Exception as e:
            print(f"Send error: {e}")
            return False
    
    def on_message_received(self, packet):
        """Handle received message"""
        if not self.key_exchange_complete:
            return
        
        # Parse and decrypt packet
        plaintext, success, error_msg = self.crypto.parse_packet(packet)
        
        # Extract packet components for logging
        if len(packet) >= 12 + 16 + 32:
            iv = packet[:12]
            ciphertext = packet[12:-48]
            gcm_tag = packet[-48:-32]
            received_hmac = packet[-32:]
            
            # Recompute HMAC for verification
            hmac_data = iv + ciphertext + gcm_tag
            hmac_verified = self.crypto.verify_hmac(hmac_data, received_hmac)
            
            # Log the received message
            self.logger.log_receive(
                plaintext=plaintext if success else None,
                aes_key=self.crypto.aes_key,
                hmac_key=self.crypto.hmac_key,
                iv=iv,
                ciphertext=ciphertext,
                gcm_tag=gcm_tag,
                received_hmac=received_hmac,
                hmac_verified="PASS" if hmac_verified else "FAIL",
                success=success,
                error_msg=error_msg if not success else None
            )
        
        if success:
            # Display the message in GUI
            self.gui.add_received_message(plaintext)
        else:
            # Display error
            self.gui.add_system_message(f"SECURITY WARNING: {error_msg}")
    
    def disconnect(self):
        """Disconnect from peer"""
        if self.network:
            self.network.close()
        
        self.key_exchange_complete = False
        self.crypto = CryptoManager()  # Reset crypto state
    
    def config_changed(self, profile):
        """Handle configuration changes"""
        self.gui.add_system_message(f"Switched to {profile} network profile")
        if profile == "Home":
            self.gui.add_system_message("Using IP range: 192.168.0.x")
        else:
            self.gui.add_system_message("Using IP range: 172.16.14.x")

if __name__ == "__main__":
    # Check for cryptography library
    try:
        import cryptography
    except ImportError:
        print("=" * 60)
        print("ERROR: cryptography library not installed!")
        print("Please run: pip install cryptography")
        print("=" * 60)
        input("Press Enter to exit...")
        sys.exit(1)
    
    # Run the application
    app = SecureChatApp()
    app.start()