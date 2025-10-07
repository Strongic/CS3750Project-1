
import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Scanner;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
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


    // Read secret symmetric Kxy and convert to 16 byte AES key
    public static SecretKey loadAESKey(String filename) throws Exception {
        // paths -> creats path name to filename. Files.readAllBytes -> ensures entire file is read into a byte[]
        // new String object with UTF-8 parameter converts raw byte array from filename to Java String
        // stores session key into keyString
        String keyString = new String(Files.readAllBytes(Paths.get(filename)), "UTF-8");

        // ensure the key length is 16 chars (128 bits)
        if (keyString.length() != 16) {
            throw new IllegalArgumentException("AES key must be 16 characters. Current key:" + keyString.length());
        }

        // now that we have the correct key loaded, we need to convert back to raw bytes for proper AES usage
        byte[] keyBytes = keyString.getBytes("UTF-8");

        // wrap byte string in key spec class that returns the SecretKey Object for the Cipher to use
        SecretKeySpec secretKeyReturn = new SecretKeySpec(keyBytes, "AES");
        return secretKeyReturn;
    }

    public static void main(String[] args) throws Exception {

        // load AES session key
        SecretKey Kxy = loadAESKey("./symmetric.key");
        

        // load message from user input 
        Scanner sc = new Scanner(System.in);
        System.out.print("Input the name of the message file:");
        String messageFileName = sc.nextLine();

        // find and read message
        byte[] messageBytes = Files.readAllBytes(Paths.get(messageFileName));

        // get session key kxy as bytes
        byte[] kxyBytes = Kxy.getEncoded();

        // initialize byte array for .kmk file
        byte[] kmk = new byte[kxyBytes.length + messageBytes.length + kxyBytes.length];
        
        // append Kxy | M | Kxy -> [kxyBytes][messageBytes][kxyBytes]
        System.arraycopy(kxyBytes, 0, kmk, 0, kxyBytes.length);
        System.arraycopy(messageBytes, 0, kmk, kxyBytes.length, messageBytes.length);
        System.arraycopy(kxyBytes, 0, kmk, kxyBytes.length + messageBytes.length, kxyBytes.length);

        // write Kxy | M | Kxy to message.kmk
        Files.write(Paths.get("message.kmk"), kmk);

        // apply SHA256 over message.kmk
        


        // save digest bytes to message.khmac and display in hex to user (let user invert first byte for texting)
    


        


    }
}
    



// AES-encrypt the original message M using Kxy and write ciphertext to message.aescipher. (Use Cipher.update + doFinal pattern; read in blocks).

// RSA-encrypt Kxy with Ky+ using RSA/ECB/PKCS1Padding and save RSA ciphertext into kxy.rsacipher (for 1024-bit RSA this yields 128 bytes).

// Done — copy message.khmac, message.aescipher, and kxy.rsacipher to Receiver for testing.




