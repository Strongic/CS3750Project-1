/*
Read YPrivate.key (Ky–) — reconstruct PrivateKey.

Read kxy.rsacipher, RSA-decrypt with Ky– → recover Kxy; save it to message.kmk and display Kxy in hex.

Read message.aescipher, AES-decrypt using Kxy to recover M. Write M to the user-specified output filename and append M to message.kmk (i.e., message.kmk becomes Kxy || M || Kxy after you append Kxy at the end).

Append Kxy to message.kmk.

Read message.kmk and compute SHA-256 over Kxy || M || Kxy. Compare to message.khmac provided — display both hex digests and pass/fail.
*/