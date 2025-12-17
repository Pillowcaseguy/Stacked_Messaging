import sympy

def generate_keys(): # Public, Private Key returned in this order!
    p = sympy.randprime(2 ** 511, 2 ** 512) # Yeah. AI, save me!
    q = sympy.randprime(2 ** 511, 2 ** 512) # RSA was breaking so I need to do this.

    n = p * q  # Public (n is)

    toilet = (p - 1) * (q - 1)  # I know it's totient lol
    e = 65537  # Public. 65537 is the standard, apparently.

    if sympy.gcd(e, toilet) != 1:
        raise ValueError("e and totient must be coprime")

    d = pow(e, -1, toilet)  # PRIVATE

    assert (e * d) % toilet == 1 # Another check.

    return (e, n), (d, n)

def rsa_encrypt(received_bytes, public_key): # Send us our own public key, and AES bytes!
    # The client is using this.
    e, n = public_key["e"],public_key["n"]

    # Convert 16 bytes into one big integer
    key_as_int = int.from_bytes(received_bytes, 'big')

    # RSA encryption: ciphertext = plaintext^e mod n
    return pow(key_as_int, e, n)

def rsa_decrypt(key_as_int, private_key): # Send us our own private key, and the encrypted AES key from the client!
    # The server is using this.
    d, n = private_key
    decrypted_int = pow(key_as_int, d, n) # This is decryption

    return decrypted_int.to_bytes(16, 'big')
