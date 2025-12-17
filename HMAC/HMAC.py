import hmac
import hashlib
import base64

#Neville Pochara's attempt at sending and receiving a juicy HMAC message and key

class testing_HMAC:
    def __init__(self,key):
        self.secret_key = key
        self.encoded_hmac = None

    def compute_hmac(self,message): # This computes our hmac. It also sets our internal encoded_hmac value for use.
        # Choose a hash function
        hash_algorithm = hashlib.sha256
        # Compute the HMAC using the chosen hash function and the secret key
        hmac_object = hmac.new(self.secret_key.encode(), message.encode(), hash_algorithm)
        # Get the digest (HMAC value)
        hmac_digest = hmac_object.digest()
        # Encode the digest to Base64 or hexadecimal
        encoded_hmac = base64.b64encode(hmac_digest).decode()  # Base64 encoding
        self.encoded_hmac = encoded_hmac

    def verify_message(self,message,sent_hmac): #message: The user message. sent_hmac: The user's generated hmac.
        #This is the website receiving the user message + their hmac, and comparing it with our own!
        theMessage = message
        if not self.encoded_hmac:
            print("No encoded hmac value built yet. Please run compute_hmac().")
            return
        else:

            test_hmac = hmac.new(self.secret_key.encode(),theMessage.encode(),hashlib.sha256).digest() #Key, message, then the algorithm (hashlib.sha256)
            test_hmac = base64.b64encode(test_hmac).decode() #Encode then decode
            print(test_hmac)

            if hmac.compare_digest(test_hmac,sent_hmac): #User's hmac + our own computed one match
                #Allegedly, doing == is opening our program up to a timing attack. I learned something new today!
                print("Message Verification Successful.")
                return True
            else: #If it was tampered with we fail.
                print("THE MESSAGE OR SOMETHING WAS TAMPERED WITH ALERT\nMessage Verification Failed.")
                return False

    def return_encoded_hmac(self):
        if not self.encoded_hmac:
            print("No encoded hmac value built yet. Please run compute_hmac().")
        else:
            return self.encoded_hmac
