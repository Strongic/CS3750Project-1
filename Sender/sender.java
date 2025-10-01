
import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
// import javax.management.loading.PrivateClassLoader;



// Objective: Calculate SHA256 (Kxy || M || Kxy), AES-En Kxy(M), and AES-En Kxy+(M)

public class sender {

    // Read Public.key (K+) — reconstruct PublicKey from saved modulus and exponent.
    public static PublicKey loadRSAPublicKey(String filename) throws Exception {

        // FileInputStream -> opens file, returns raw byte stream. BufferedInputStream -> wraps raw stream with buffer by reading bytes in larger chunks
        // ObjectInputStream -> wraps the buffered byte stream with object-deserializer and reconstructs Java objects such as BigInteger storing mod/exp
        try(ObjectInputStream oin = new ObjectInputStream(new BufferedInputStream(new FileInputStream(filename)))) {
            BigInteger mod = (BigInteger) oin.readObject(); // syntax for grabbing mod from key file ---- readObject (casting) is needed to cast the expected type
            BigInteger exp = (BigInteger) oin.readObject(); // syntax for grabbing exp from key file
            RSAPublicKeySpec spec = new RSAPublicKeySpec(mod, exp); // container class that holdes (mod, exp) 
            KeyFactory factory = KeyFactory.getInstance("RSA"); // specify the algorithm used on mod and exp to construct the key (think finding n & e)
            return factory.generatePublic(spec); // generates the useable key from the mod/exp grabbed from the files with respective RSA algorithm
        }
    }
    // Read Private.key (K-) - reconstruct PrivateKey from saved mod
    public static PrivateKey loadRSAPrivateKey(String filename) throws Exception {

        try (ObjectInputStream oin = new ObjectInputStream(new BufferedInputStream(new FileInputStream(filename)))) {
            BigInteger mod = (BigInteger) oin.readObject();
            BigInteger exp = (BigInteger) oin.readObject();
            RSAPrivateKeySpec spec = new RSAPrivateKeySpec(mod, exp);
            KeyFactory factory = KeyFactory.getInstance("RSA");
            return factory.generatePrivate(spec);
        }
    }






}
    



// Read symmetric.key (text) or your generated Kxy (16 chars) — convert to 16 byte AES key (UTF-8).

// Ask user for the message filename (M). Do not assume text — read bytes.

// Create message.kmk: write Kxy || M || Kxy to that file (binary).

// Compute SHA-256 over Kxy || M || Kxy, save digest bytes to message.khmac, display in hex. Optionally let user invert first byte for testing.

// AES-encrypt the original message M using Kxy and write ciphertext to message.aescipher. (Use Cipher.update + doFinal pattern; read in blocks).

// RSA-encrypt Kxy with Ky+ using RSA/ECB/PKCS1Padding and save RSA ciphertext into kxy.rsacipher (for 1024-bit RSA this yields 128 bytes).

// Done — copy message.khmac, message.aescipher, and kxy.rsacipher to Receiver for testing.




