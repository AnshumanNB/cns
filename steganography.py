import os
from dotenv import load_dotenv
from diffusers import DiffusionPipeline
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC as PBKDF2
import google.genai as genai
from PIL import Image

class MessageEncryption: 
    ALGORITHM = algorithms.AES
    KEY_SIZE = 32  # 256 bits
    BLOCK_SIZE = 16  # 128 bits
    SALT_SIZE = 16
    ITERATIONS = 100000
    
    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        """Derive AES key from password using PBKDF2."""
        kdf = PBKDF2(
            algorithm=hashes.SHA256(),
            length=MessageEncryption.KEY_SIZE,
            salt=salt,
            iterations=MessageEncryption.ITERATIONS,
            backend=default_backend()
        )
        return kdf.derive(password.encode())
    
    @staticmethod
    def encrypt(plaintext: str, password: str = "steganography") -> bytes:
        #Encrypt message using AES-256-CBC.Returns: salt + iv + ciphertext (all concatenated)
        plaintext_bytes = plaintext.encode('utf-8')
        salt = os.urandom(MessageEncryption.SALT_SIZE)
        key = MessageEncryption._derive_key(password, salt)
        iv = os.urandom(MessageEncryption.BLOCK_SIZE)
        
        cipher = Cipher(
            MessageEncryption.ALGORITHM(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        
        # Add PKCS7 padding
        padding_length = MessageEncryption.BLOCK_SIZE - (len(plaintext_bytes) % MessageEncryption.BLOCK_SIZE)
        padded_plaintext = plaintext_bytes + bytes([padding_length] * padding_length)
        ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
        return salt + iv + ciphertext
    
    @staticmethod
    def decrypt(encrypted_data: bytes, password: str = "steganography") -> str:
        #Expected format: salt + iv + ciphertext
        if len(encrypted_data) < MessageEncryption.SALT_SIZE + MessageEncryption.BLOCK_SIZE:
            raise ValueError("Encrypted data too short")
        
        salt = encrypted_data[:MessageEncryption.SALT_SIZE]
        iv = encrypted_data[MessageEncryption.SALT_SIZE:MessageEncryption.SALT_SIZE + MessageEncryption.BLOCK_SIZE]
        ciphertext = encrypted_data[MessageEncryption.SALT_SIZE + MessageEncryption.BLOCK_SIZE:]
        key = MessageEncryption._derive_key(password, salt)
        
        cipher = Cipher(
            MessageEncryption.ALGORITHM(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Remove PKCS7 padding
        padding_length = padded_plaintext[-1]
        plaintext = padded_plaintext[:-padding_length].decode('utf-8')
        
        return plaintext

# IMAGE GENERATION MODULE
class ImageGenerator:
    # Store the client instance as a class variable
    _client: genai.Client = None

    @classmethod
    def initialize_api(cls, api_key: str = None):
        if api_key:
            cls._client = genai.Client(api_key=api_key)
        else:
            cls._client = genai.Client()

    @classmethod
    def _get_client(cls) -> genai.Client:
        #Ensure the client is initialized
        if cls._client is None:
            # Fallback auto-initialization from environment variables
            cls._client = genai.Client()
        return cls._client

    @classmethod
    def sanitize_and_expand_prompt(cls, user_prompt: str) -> str:
        try:
            client = cls._get_client()
            enhancement_prompt = f"""You are an expert at crafting detailed, vivid image descriptions for image generation models.
Take this user prompt and:
1. Ensure it's appropriate and safe
2. Expand it with more vivid details
3. Add artistic direction if needed
4. Keep it under 300 characters
User prompt: "{user_prompt}"
Return ONLY the enhanced prompt, nothing else."""
            
            response = client.models.generate_content(
                model='gemini-3.1-flash-lite',
                contents=enhancement_prompt
            )
            enhanced = response.text.strip()
            print(f"\n✓ Original prompt: {user_prompt}")
            print(f"✓ Enhanced prompt: {enhanced}\n")
            return enhanced
        
        except Exception as e:
            print(f"⚠ Error enhancing prompt: {e}")
            print(f"✓ Using original prompt: {user_prompt}\n")
            return user_prompt
    
    @classmethod
    def generate_image(cls, prompt: str, output_path: str = "envelope.png") -> str:
        try:
            pipe = DiffusionPipeline.from_pretrained("stabilityai/sd-turbo", device_map="cuda")
            run = pipe(prompt)
            result = run.images[0]
            result.save(output_path)
            print(f"✓ Image generated and saved to {output_path}")
            return output_path
        
        except Exception as e:
            print(f"✗ Error generating image: {e}")
            raise

# STEGANOGRAPHY MODULE
class Steganography:
    """Hide and extract encrypted messages in image alpha channels."""
    
    @staticmethod
    def message_to_binary(data: bytes) -> str:
        return ''.join(format(byte, '08b') for byte in data)
    
    @staticmethod
    def binary_to_message(binary_str: str) -> bytes:
        if len(binary_str) % 8 != 0:
            raise ValueError("Binary string length must be multiple of 8")
        return bytes(int(binary_str[i:i+8], 2) for i in range(0, len(binary_str), 8))
    
    @staticmethod
    def hide_message_in_image(
        image_path: str,
        encrypted_message: bytes,
        output_path: str = "test.png"
    ) -> str:
        img = Image.open(image_path)
        width, height = img.size
        total_pixels = width * height
        
        binary_message = Steganography.message_to_binary(encrypted_message)
        message_length_bits = format(len(binary_message), '032b')  # 32-bit length header
        full_binary = message_length_bits + binary_message
        
        if len(full_binary) > total_pixels:
            raise ValueError(
                f"Message too large! Requires {len(full_binary)} pixels, "
                f"but image only has {total_pixels} pixels."
            )
        
        pixels = img.load()
        
        # Hide bits in alpha values
        bit_index = 0
        for y in range(height):
            for x in range(width):
                if bit_index < len(full_binary):
                    r, g, b, a = pixels[x, y]
                    bit = int(full_binary[bit_index])
                    new_alpha = 255 if bit == 1 else 249
                    pixels[x, y] = (r, g, b, new_alpha)
                    bit_index += 1
        
        # Save stego image
        img.save(output_path, 'PNG')
        print(f"✓ Message hidden in image: {output_path}")
        print(f"  - Message size: {len(encrypted_message)} bytes ({len(binary_message)} bits)")
        print(f"  - Pixels used: {len(full_binary)} / {total_pixels}")
        
        return output_path
    
    @staticmethod
    def extract_message_from_image(image_path: str) -> bytes:
        img = Image.open(image_path)
        
        if img.mode != 'RGBA':
            img = img.convert('RGBA')
        
        width, height = img.size
        pixels = img.load()
        
        binary_data = ""
        for y in range(height):
            for x in range(width):
                r, g, b, a = pixels[x, y]
                bit = 1 if a >= 250 else 0  # Threshold to distinguish 250 from 255
                binary_data += str(bit)
        
        # Extract message length from first 32 bits
        message_length_bits = int(binary_data[:32], 2)
        message_binary = binary_data[32:32 + message_length_bits]
        if len(message_binary) % 8 != 0:
            raise ValueError("Extracted binary data is corrupted")
        
        return Steganography.binary_to_message(message_binary)

# MAIN WORKFLOW
def main():
    print("STEGANOGRAPHY AES")
    load_dotenv()  # Load environment variables from .env
    api_key = os.getenv('GOOGLE_API_KEY')
    if not api_key:
        api_key = input("\n🔑 Enter your Google AI API key: ").strip()
        if not api_key:
            print("✗ API key required")
            return
    
    ImageGenerator.initialize_api(api_key)
    print("STEP 1: Image Prompt")
    user_prompt = input("📝 Enter your image prompt: ").strip()
    if not user_prompt:
        print("✗ Prompt cannot be empty")
        return
    
    print("STEP 2: Prompt Enhancement")
    enhanced_prompt = ImageGenerator.sanitize_and_expand_prompt(user_prompt)
    
    print("STEP 3: Image Generation")
    try:
        image_path = ImageGenerator.generate_image(enhanced_prompt, "envelope.png")
    except Exception as e:
        print(f"✗ Failed to generate image: {e}")
        return
    
    print("STEP 4: Message Encryption")
    
    if not os.path.exists("message.txt"):
        print("✗ message.txt not found in current directory")
        return
    
    with open("message.txt", 'r', encoding='utf-8') as f:
        original_message = f.read()
    
    print(f"✓ Read message from message.txt ({len(original_message)} characters)")
    encrypted_message = MessageEncryption.encrypt(original_message)
    print(f"✓ Message encrypted with AES-256-CBC")
    print(f"  - Encrypted size: {len(encrypted_message)} bytes")
    print("STEP 5: Steganography (Hide Message)")
    
    stego_image_path = Steganography.hide_message_in_image(
        "envelope.png",
        encrypted_message,
        "test.png"
    )

    print("STEP 6: Verification & Output")
    max_attempts = 3
    attempt = 1
    while attempt <= max_attempts:
        try:
            print(f"\n🔍 Verification attempt {attempt}/{max_attempts}...")
            extracted_encrypted = Steganography.extract_message_from_image("test.png")
            decrypted_message = MessageEncryption.decrypt(extracted_encrypted)
            
            if decrypted_message == original_message:
                print("✓ Verification PASSED - Messages match perfectly!")
                print(f"✓ Decrypted message ({len(decrypted_message)} characters):")
                print(f"   {decrypted_message[:200]}{'...' if len(decrypted_message) > 200 else ''}")
                
                os.replace("test.png", "output.png")
                print("\n✓ File renamed: test.png → output.png")
                print("✓ STEGANOGRAPHY COMPLETE!")
                print(f"📁 Generated files:")
                print(f"   - envelope.png (carrier image)")
                print(f"   - output.png (stego image with hidden message)")
                return
            
            else:
                print("✗ Verification FAILED - Decrypted message doesn't match!")
                print(f"Expected: {original_message[:50]}...")
                print(f"Got:      {decrypted_message[:50]}...")
                
                if attempt < max_attempts:
                    print(f"⚠ Retrying... (attempt {attempt + 1}/{max_attempts})")
                    attempt += 1
                else:
                    print("✗ Max verification attempts reached - aborting")
                    return
        
        except Exception as e:
            print(f"✗ Error during verification: {e}")
            if attempt < max_attempts:
                print(f"⚠ Retrying... (attempt {attempt + 1}/{max_attempts})")
                attempt += 1
            else:
                print("✗ Max verification attempts reached - aborting")
                return

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n✗ Interrupted by user")
    except Exception as e:
        print(f"\n✗ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
