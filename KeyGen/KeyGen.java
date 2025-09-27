
/*
1. Create a pair of RSA public and private keys for X, Kx+ and Kx–
2. Create a pair of RSA public and private keys for Y, Ky+ and Ky–
3. Get the modulus and exponent of each RSA public or private key and save them into files named “XPublic.key”, “XPrivate.key”,
   “YPublic.key”, and “YPrivate.key”, respectively;
4. Take a 16-character user input from the keyboard and save this 16-character string to a file named “symmetric.key”. This
   string’s 128-bit UTF-8 encoding will be used as the 128-bit AES symmetric key, Kxy, in your application.
 */


import java.io.*;
import java.math.BigInteger;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Scanner;



public class KeyGen {
    public static void main(String[] args) throws Exception{



    // Generate RSA keys
    SecureRandom random = new SecureRandom();
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
    keyGen.initialize(1024, random); // initialize keysize with 1024 bits

    // RSA X keys - sender
    KeyPair xKeyPair = keyGen.generateKeyPair();
    Key xPublicKey = xKeyPair.getPublic();
    Key xPrivateKey = xKeyPair.getPrivate();

    // RSA Y keys - receiver
    KeyPair yKeyPair = keyGen.generateKeyPair();
    Key yPublicKey = yKeyPair.getPublic();
    Key yPrivateKey = yKeyPair.getPrivate();

  
    // save keys to respective files
    saveKey(xPublicKey, "XPublic.key");
    saveKey(xPrivateKey, "XPrivate.Key");
    saveKey(yPublicKey, "YPublic.key");
    saveKey(yPrivateKey, "YPrivate.key");


    // grab user input for AES symmetric key
    try (Scanner scan = new Scanner(System.in)){
      String symmetricKey = "";

      while (true){
        System.out.println("Enter a 16-character string for the AES key:");
        symmetricKey = scan.nextLine();

        if (symmetricKey.length() == 16 ) {
          break;
        } else {
          System.out.println("Error: Key must be exactly 16 characters! Try again \n");
        }
      }

      try (FileWriter fw = new FileWriter("symmetric.key")) {
        fw.write(symmetricKey);
      }

      }

    }
  
  // we might be "saving the key" but we are actually saving the modulus and exponent that describes the key
  public static void saveKey(Key key, String fileName) throws Exception {
    KeyFactory factory = KeyFactory.getInstance("RSA"); // key factory allows for translation of keys between objects and raw numbers

    if (key instanceof PublicKey) {
      RSAPublicKeySpec pubSpec = factory.getKeySpec(key, RSAPublicKeySpec.class);
      saveToFile(fileName, pubSpec.getModulus(), pubSpec.getPublicExponent());
    }

    else if (key instanceof PrivateKey) {
      RSAPrivateKeySpec privSpec = factory.getKeySpec(key, RSAPrivateKeySpec.class);
      saveToFile(fileName, privSpec.getModulus(), privSpec.getPrivateExponent());
    }

    
  }

  // helper function to "save key"
  // here we can grab the modulus and exponent of the key and write to a file
  public static void saveToFile(String fileName, BigInteger mod, BigInteger exp) throws IOException {
    System.out.println("Write to " + fileName + ": modulus = " + mod.toString() + ", exponent = " + exp.toString() + "\n");

    // wrap in try this way allows for errors to be thrown before closing prematurely
    try(ObjectOutputStream oout = new ObjectOutputStream(new BufferedOutputStream(new FileOutputStream(fileName)))) {

    oout.writeObject(mod);
    oout.writeObject(exp); 

    }


 /*dont think we need a try catch block like this that was given in the RSAConfidentiality.java since the method already throws IOException */
    // try {
    //   oout.writeObject(mod);
    //   oout.writeObject(exp);
    // } catch (Exception e) {
    //   throw new IOException("Unexpected Error", e);

    // } finally {
    //   oout.close();
    // }
    
  }


}
