import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Scanner;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

public class receiver {

    // Load RSA private key
    public static PrivateKey loadRSAPrivateKey(String filename) throws Exception {
        try (ObjectInputStream oin = new ObjectInputStream(new BufferedInputStream(new FileInputStream(filename)))) {
            BigInteger mod = (BigInteger) oin.readObject();
            BigInteger exp = (BigInteger) oin.readObject();
            RSAPrivateKeySpec spec = new RSAPrivateKeySpec(mod, exp);
            KeyFactory factory = KeyFactory.getInstance("RSA");
            return factory.generatePrivate(spec);
        }
    }

    // RSA decrypt
    public static byte[] rsaDecrypt(byte[] cipherBytes, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(cipherBytes);
    }

    // Convert byte into hex
    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
    
    // Check if hashes match
    public static boolean compareBytes(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        for (int i = 0; i < a.length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    public static void main(String[] args) throws Exception {
        Scanner sc = new Scanner(System.in);

        // Req 1
        String privKeyFile = "YPrivate.key";
        String rsaCipherFile = "kxy.rsacipher";
        String aesCipherFile = "message.aescipher";
        String hmacFile = "message.khmac";

        // Req 3
        System.out.print("Input the name of the message file: ");
        String outputFile = sc.nextLine().trim();
        if (outputFile.isEmpty()) outputFile = "message.dec";

        // Load private key 
        // Req 2
        PrivateKey yPrivateKey = loadRSAPrivateKey(privKeyFile);

        // Decrypt Kxy 
        // Req 4
        byte[] rsaCipherBytes = Files.readAllBytes(Paths.get(rsaCipherFile));
        byte[] kxyBytes = rsaDecrypt(rsaCipherBytes, yPrivateKey);
        System.out.println("Recovered symmetric key (Kxy) in hex: " + bytesToHex(kxyBytes));

        // Build message.kmk and AES-decrypt message
        try (FileOutputStream kmkOut = new FileOutputStream("message.kmk")) {
            kmkOut.write(kxyBytes); // leading Kxy

            // Req 5
            Cipher aesCipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            SecretKeySpec Kxy = new SecretKeySpec(kxyBytes, "AES");
            aesCipher.init(Cipher.DECRYPT_MODE, Kxy);

            try (CipherInputStream cis = new CipherInputStream(new FileInputStream(aesCipherFile), aesCipher);
                 FileOutputStream outFile = new FileOutputStream(outputFile)) {

                byte[] buffer = new byte[1024]; // multiple of 16
                int n;
                while ((n = cis.read(buffer)) != -1) {
                    // write to output file
                    outFile.write(buffer, 0, n);
                    // append plaintext to message.kmk
                    kmkOut.write(buffer, 0, n);   
                }
            }

            // trailing Kxy
            kmkOut.write(kxyBytes);
        }

        System.out.println("Decrypted message saved to " + outputFile + " and message.kmk created.");

        // Compute SHA256(Kxy || M || Kxy)
        // Req 6
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new BufferedInputStream(new FileInputStream("message.kmk"))) {
            byte[] buf = new byte[4096];
            int r;
            while ((r = in.read(buf)) != -1) sha256.update(buf, 0, r);
        }
        byte[] localHash = sha256.digest();
        byte[] receivedHash = Files.readAllBytes(Paths.get(hmacFile));

        // Compare hash
        System.out.println("Local Hash:     " + bytesToHex(localHash));
        System.out.println("Received Hash:  " + bytesToHex(receivedHash));

        if (compareBytes(localHash, receivedHash)) {
            System.out.println("Hash verified");
        } else {
            System.out.println("Hash mismatch");
        }

        sc.close();
    }
}