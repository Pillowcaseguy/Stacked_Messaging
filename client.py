from RSA import RSA
from AES_Encryption import AES
from HMAC import HMAC
from Serialization import Serialization
import requests
import json

# Neville Pochara's client code.
# The client is a one-time run. Maybe I should make it do more?
# This client is a simulator of the work browsers do! All the RSA, AES, etc.

response = requests.get("http://localhost:8001/RSA") # Fetch the server's public key

public_key = response.json()

AES_key = AES.generate_AES_key() # Create an AES Key

print(AES_key.hex()) # Our session key

encrypted_AES_key = RSA.rsa_encrypt(AES_key,public_key) # Encrypt - using the public key we fetched!

response = requests.post("http://localhost:8001/establish-session",
                        json={"encrypted_aes_key": encrypted_AES_key}) # Send payload of our encrypted key
# The server can decrypt it with its super private key! So now the key is symmetric

print(response.text)
session_id = response.json()["session_id"]

student = Serialization.Student(1877389340, "Bob B. Jones", "3487 Run Rd", 21, "267-6437", "bbjones@yahoo.com")

unencrypted_data = json.dumps(student.to_dict()) # Dict to Json!

encrypted_data = AES.encrypt_message(unencrypted_data, AES_key) # Encrypt Student Dict, and get the vital encryption information.

hmac_handler = HMAC.testing_HMAC(AES_key.hex())  # Use AES key as HMAC key, as that's the point
hmac_handler.compute_hmac(encrypted_data['ciphertext'])
message_hmac = hmac_handler.return_encoded_hmac() # Uhh... My HMAC file is a little bit confusingly structured.

# Send everything to server. We encrypt the main message, but the rest of the stuff is fine.
payload = {
    "session_id": session_id,
    "ciphertext": encrypted_data['ciphertext'],
    "tag": encrypted_data['tag'],
    "nonce": encrypted_data['nonce'],
    "hmac": message_hmac
}

response = requests.post("http://localhost:8001/send-message",
                        json=payload) # Shove it into the server

print(response.text) # Thanks for your response