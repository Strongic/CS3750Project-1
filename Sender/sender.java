
import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Scanner;
import javax.crypto.Cipher;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;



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
    // Read Private.key (K−) — reconstruct PrivateKey from saved modulus and exponent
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
        System.out.println("Input the name of the message file: ");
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
        

        // **testing**
        Path kmkPath = Paths.get("message.kmk");
        if (Files.exists(kmkPath)) {
        System.out.println("message.kmk written successfully (" + Files.size(kmkPath) + " bytes)");
        } else {
        System.out.println("message.kmk not found!");
        } 

        // apply SHA256 over message.kmk
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");

        // read message.kmk piece by piece and update hash
        try (InputStream in = new BufferedInputStream(new FileInputStream("message.kmk"))) {
            byte[] buffer = new byte[1024];
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                sha256.update(buffer, 0, bytesRead);
            }

        }

        byte[] digest = sha256.digest();

        // prompt user to invert first byte for testing
        try (Scanner scan = new Scanner(System.in)) {
            System.out.println("Do you want to invert the 1st byte in SHA256(Kxy||M||Kxy)? (Y or N) ");
            String choice = scan.nextLine().trim().toUpperCase();
        
            if (choice.equals("Y")) {
                digest[0] = (byte) ~digest[0];
                System.out.println("The 1st byte has been inverted for testing");
                
            }
            // save digest to message.khmac
            Files.write(Paths.get("message.khmac"), digest);
        }


        // **testing**
        Path khmacPath = Paths.get("message.khmac");
        if (Files.exists(khmacPath)) {
        System.out.println("message.khmac written successfully (" + Files.size(khmacPath) + " bytes)");
        } else {
        System.out.println("message.khmac not found!");
        }

        // display in hex bytes
        System.out.println("HMAC in hex bytes:");
            for (int i = 0; i < digest.length; i++) {
                System.out.printf("%02X ", digest[i]); // uppercase hex with space
                if ((i + 1) % 16 == 0) System.out.println(); // optional: wrap every 16 bytes for readability
            }
        System.out.println();
    
        // AES encrypt original message by reading in 1024 byte blocks and then written to message.aescipher
        Cipher aesCipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aesCipher.init(Cipher.ENCRYPT_MODE, Kxy); // prepares AES cipher with session key
        try(FileInputStream fis = new FileInputStream(messageFileName);
            FileOutputStream fos = new FileOutputStream("message.aescipher")) {

            try (CipherOutputStream cos = new CipherOutputStream(fos, aesCipher)) { // COS automatically calles Cipher.update() for each blcok and Cipher.doFinal() when closed
                byte[] buffer = new byte[1024];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    cos.write(buffer, 0, bytesRead);
                }
            }
        }

        // **testing**
        Path aescipherPath = Paths.get("message.aescipher");
        if (Files.exists(aescipherPath)) {
        System.out.println("message.aescipher written successfully (" + Files.size(aescipherPath) + " bytes)");
        } else {
        System.out.println("message.aescipher not found!");
        } 


        // RSA-encrypt the AES session key with receiers (y's) public key
        PublicKey KyPlus = loadRSAPublicKey("./YPublic.key");

        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, KyPlus);

        // encrypt Kxy using raw bytes
        byte[] rsaCipherText = rsaCipher.doFinal(Kxy.getEncoded());

        // write RSA ciphertext to kxy.rsacipher
        Files.write(Paths.get("kxy.rsacipher"), rsaCipherText);


        // **testing**
        Path rsaCipherPath = Paths.get("kxy.rsacipher");
        if (Files.exists(rsaCipherPath)) {
        System.out.println("kxy.rsacipher written successfully (" + Files.size(rsaCipherPath) + " bytes)");
        } else {
        System.out.println("kxy.rsacipher not found!");
        }

        
    }
}
    
// Done — copy message.khmac, message.aescipher, and kxy.rsacipher to Receiver for testing.




