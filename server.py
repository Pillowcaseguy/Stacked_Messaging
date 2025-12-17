from RSA import RSA
from HMAC import HMAC
from AES_Encryption import AES
from flask import Flask, request, jsonify, json
from Serialization import Serialization

# Neville Pochara's server code.

public_key, private_key = RSA.generate_keys()
session_keys = {} # I think this can handle multiple clients!

app = Flask(__name__)

@app.route("/health",methods=["GET"])
def health_handler():
    return jsonify({"status": "ok"})


@app.route("/RSA",methods=["GET"])
def return_public_key(): # This will fetch the server's generated public key and send it to the client if asked for
    e, n = public_key[0],public_key[1]
    return jsonify({"e": e, "n": n})  # Return as separate numbers


@app.route("/establish-session",methods=["POST"]) # This will approve and create a valid session_id, after being given an AES Key.
def handle_establish():
    try:
        data = request.json
        encrypted_aes_key = data["encrypted_aes_key"] # Thanks for your key, client! Encrypted with our public stuff!
        # So no snooper can get the key.

        print(f"Received encrypted AES key: {encrypted_aes_key}")

        # Decrypt the AES key using RSA private key
        aes_key = RSA.rsa_decrypt(encrypted_aes_key, private_key)

        print(f"Decrypted AES key: {aes_key.hex()}")

        # Generate a session ID (simplest approach). Thanks AI. I wasn't sure how to track clients
        import uuid

        session_id = str(uuid.uuid4())

        # Store the AES key for this session
        session_keys[session_id] = aes_key

        print(f"Session {session_id} established")

        return jsonify({
            "status": "success",
            "session_id": session_id,
            "message": "Secure session established"
        })

    except Exception as e:
        print(f"Error establishing session: {e}")
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route("/send-message",methods=["POST"])
def handle_message():
    """try:
            data = request.json
            print("Not error!")
            print(data)
            return jsonify({"sent_confirmation": "true"}), 200

        except Exception as e:
            print("Some error or something!")
            return jsonify({"status": "error", "message": str(e)}), 400"""
    try:
        data = request.json

        # Verify session exists
        session_id = data.get("session_id")
        if not session_id or session_id not in session_keys:
            return jsonify({"status": "error", "message": "Invalid session"}), 401 # Who are you?

        # Get the AES key for this session
        aes_key = session_keys[session_id]

        # Extract all of the encrypted message's components
        ciphertext = data["ciphertext"]
        tag = data["tag"]
        nonce = data["nonce"]
        received_hmac = data["hmac"]

        print(f"\n[Session {session_id}] Received encrypted message")

        # Verify HMAC
        hmac_handler = HMAC.testing_HMAC(aes_key.hex()) # The key is the symmetric AES Key.
        hmac_handler.compute_hmac(ciphertext)

        if not hmac_handler.verify_message(ciphertext, received_hmac): # Should match as our keys align!
            return jsonify({
                "status": "error",
                "message": "HMAC verification failed."
            }), 400

        # Decrypt the message with AES
        decrypted_message = AES.decrypt_message(
            ciphertext=ciphertext,
            tag=tag,
            nonce=nonce,
            AES_key=aes_key
        )

        print(f"Decrypted message: {decrypted_message}")

        # Deserialize the Student object
        student_data = json.loads(decrypted_message)
        student = Serialization.Student(**student_data)

        print(f"Deserialized student object: {student}")

        return jsonify({
            "status": "success",
            "message": "Message received and verified",
            "student": student.to_dict()
        }), 200

    except Exception as e:
        print(f"Error processing message: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({"status": "error", "message": str(e)}), 400

if __name__ == "__main__":
    print("REST server listening on http://localhost:8001")
    app.run(host="localhost", port=8001)


