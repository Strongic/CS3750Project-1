
/* 
Objective: Calculate SHA256 (Kxy || M || Kxy), AES-En Kxy(M), and AES-En Kxy+(M)

First:
    - Generate AES session key (Kxy) -> Symmetric key (one key used by both parties)
        - This key will be written to the start and end of message (Kxy||M||Kxy)



    
Second:
    - Open input from user for message
    - Write kxy first, then copy the message in chunks, then write kxy at the end for (Kxy||M||Kxy)
    - use buffer?

Third: 
    - Compute SHA-256 over (Kxy||M||Kxy) using streaming (not loading entire file)
        - use MessageDigest and feed the file piece by piece (multiple of 1024 bytes)

Fourth:
    - Prompt user to invert first byte
    - If Y -> flip first byte and write to "message.khmc"
    - If N -> make no change

Fifth:
    - AES enrypt just message M using Kxy
        - somehow locate just message M
    - Save to "message.aescipher"

Sixth:
    - RSA Encrypt Kxy with receivers public key
        - use Cipher.getInstance("RSA/ECB/PKCS1Padding") and doFinal(kxy)
    - Save to "kxy. rsacipher"
 */



