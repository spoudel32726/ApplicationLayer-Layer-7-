// OneTimePad.java
import java.security.SecureRandom;
import java.util.Base64;

public class OneTimePad {

    public static void main(String[] args) {
        String message = "MY NAME IS UNKNOWN";
        byte[] key = generateKey(message.length());
        String ciphertext = encrypt(message, key);
        String decrypted = decrypt(ciphertext, key);

        System.out.println("=== ONE-TIME PAD ENCRYPTION ===");
        System.out.println("Message:     " + message);
        System.out.println("Key (Base64): " + Base64.getEncoder().encodeToString(key));
        System.out.println("Ciphertext:   " + ciphertext);
        System.out.println("Decrypted:    " + decrypted);
        System.out.println("Match:        " + message.equals(decrypted));
    }

    public static byte[] generateKey(int length) {
        byte[] key = new byte[length];
        new SecureRandom().nextBytes(key);
        return key;
    }

    public static String encrypt(String plaintext, byte[] key) {
        byte[] data = plaintext.getBytes();
        byte[] cipher = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            cipher[i] = (byte) (data[i] ^ key[i]);
        }
        return Base64.getEncoder().encodeToString(cipher);
    }

    public static String decrypt(String ciphertext, byte[] key) {
        byte[] cipher = Base64.getDecoder().decode(ciphertext);
        byte[] plain = new byte[cipher.length];
        for (int i = 0; i < cipher.length; i++) {
            plain[i] = (byte) (cipher[i] ^ key[i]);
        }
        return new String(plain);
    }
}