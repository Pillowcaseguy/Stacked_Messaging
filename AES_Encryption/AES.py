import base64
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

def generate_AES_key():
    return get_random_bytes(16)

def encrypt_message(message, AES_key): # For client use. Encrypts the message using our AES Key.

    nonce = get_random_bytes(12)
    cipher = AES.new(AES_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())

    return {
        'ciphertext': base64.b64encode(ciphertext).decode(),
        'tag': base64.b64encode(tag).decode(),
        'nonce': base64.b64encode(nonce).decode()
    }


def decrypt_message(ciphertext, tag, nonce, AES_key): # For server use. Decrypts our message using our symmetric AES Key.
    # Decode from base64
    ciphertext_bytes = base64.b64decode(ciphertext)
    tag_bytes = base64.b64decode(tag)
    nonce_bytes = base64.b64decode(nonce)

    # Create cipher and decrypt
    cipher = AES.new(AES_key, AES.MODE_GCM, nonce=nonce_bytes)
    plaintext = cipher.decrypt_and_verify(ciphertext_bytes, tag_bytes)

    return plaintext.decode()