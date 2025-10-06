/*
Read YPrivate.key (Ky–) — reconstruct PrivateKey.

Read kxy.rsacipher, RSA-decrypt with Ky– → recover Kxy; save it to message.kmk and display Kxy in hex.

Read message.aescipher, AES-decrypt using Kxy to recover M. Write M to the user-specified output filename and append M to message.kmk (i.e., message.kmk becomes Kxy || M || Kxy after you append Kxy at the end).

Append Kxy to message.kmk.

Read message.kmk and compute SHA-256 over Kxy || M || Kxy. Compare to message.khmac provided — display both hex digests and pass/fail.
*/
import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

public class receiver {

    // --- Load RSA Private Key ---
    public static PrivateKey loadRSAPrivateKey(String filename) throws Exception {
        try (ObjectInputStream oin = new ObjectInputStream(new BufferedInputStream(new FileInputStream(filename)))) {
            BigInteger mod = (BigInteger) oin.readObject();
            BigInteger exp = (BigInteger) oin.readObject();
            RSAPrivateKeySpec spec = new RSAPrivateKeySpec(mod, exp);
            KeyFactory factory = KeyFactory.getInstance("RSA");
            return factory.generatePrivate(spec);
        }
    }

    // --- RSA Decrypt (for Kxy) ---
    public static byte[] rsaDecrypt(byte[] cipherBytes, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(cipherBytes);
    }

    // --- AES Decrypt (for M) ---
    public static byte[] aesDecrypt(byte[] cipherBytes, SecretKey secretKey) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, secretKey);
        return cipher.doFinal(cipherBytes);
    }

    // --- Compute SHA256(Kxy || M || Kxy) ---
    public static byte[] computeHash(byte[] kxyBytes, byte[] messageBytes) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(kxyBytes);
        digest.update(messageBytes);
        digest.update(kxyBytes);
        return digest.digest();
    }

    // --- Compare two byte arrays ---
    public static boolean compareBytes(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        for (int i = 0; i < a.length; i++) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    // --- Convert byte array to hex string ---
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {

        System.out.println("=== Receiver Program ===");

        // 1. Load Y's RSA private key
        PrivateKey yPrivateKey = loadRSAPrivateKey("YPrivate.key");

        // 2. Read encrypted AES key (RSA ciphertext)
        byte[] rsaCipherBytes = Files.readAllBytes(Paths.get("kxy.rsacipher"));

        // 3. Decrypt Kxy using Y's private RSA key
        byte[] kxyBytes = rsaDecrypt(rsaCipherBytes, yPrivateKey);
        SecretKeySpec Kxy = new SecretKeySpec(kxyBytes, "AES");
        System.out.println("Recovered symmetric key (Kxy): " + new String(kxyBytes, "UTF-8"));

        // 4. Decrypt message.aescipher using AES
        byte[] aesCipherBytes = Files.readAllBytes(Paths.get("message.aescipher"));
        byte[] messageBytes = aesDecrypt(aesCipherBytes, Kxy);
        Files.write(Paths.get("message.dec"), messageBytes); // save decrypted message
        System.out.println("Message decrypted and saved to message.dec");

        // 5. Compute SHA256(Kxy || M || Kxy)
        byte[] localHash = computeHash(kxyBytes, messageBytes);

        // 6. Read received hash (from sender)
        byte[] receivedHash = Files.readAllBytes(Paths.get("message.khmac"));

        // 7. Compare hashes
        System.out.println("Local Hash:    " + bytesToHex(localHash));
        System.out.println("Received Hash: " + bytesToHex(receivedHash));

        if (compareBytes(localHash, receivedHash)) {
            System.out.println("\n Hash verified and message integrity confirmed.");
        } else {
            System.out.println("\n Hash mismatch message may have been altered.");
        }
    }
}
