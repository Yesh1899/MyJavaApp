import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import javax.xml.bind.DatatypeConverter;
import java.io.StringWriter;
import java.io.IOException;
import java.io.Writer;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;

public class RSASignatureUtil {

    // Generate RSA key pair with 2048 bits
    public static KeyPair generateRSAKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA"); // RSA algorithm
        keyGen.initialize(2048); // 2048-bit key size
        return keyGen.generateKeyPair(); // generate key pair
    }

    // Convert key to PEM format string
    public static String convertToPEM(Key key, String description) throws IOException {
        PemObject pemObject = new PemObject(description, key.getEncoded()); // create PEM object
        StringWriter stringWriter = new StringWriter(); // writer for string output
        try (PemWriter pemWriter = new PemWriter(stringWriter)) {
            pemWriter.writeObject(pemObject); // write PEM object
        }
        return stringWriter.toString(); // return PEM string
    }

    // Sign message using SHA512withRSA/PSS
    public static byte[] signMessage(PrivateKey privateKey, String message) throws Exception {
        Signature signature = Signature.getInstance("SHA512withRSA/PSS"); // signature algorithm
        signature.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)); // PSS params
        signature.initSign(privateKey); // initialize with private key
        signature.update(message.getBytes("UTF-8")); // update with message bytes
        return signature.sign(); // generate signature bytes
    }

    // Verify signature using public key
    public static boolean verifySignature(PublicKey publicKey, String message, byte[] signatureBytes) throws Exception {
        Signature signature = Signature.getInstance("SHA512withRSA/PSS"); // signature algorithm
        signature.setParameter(new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1)); // PSS params
        signature.initVerify(publicKey); // initialize with public key
        signature.update(message.getBytes("UTF-8")); // update with message bytes
        return signature.verify(signatureBytes); // verify signature
    }

    public static void main(String[] args) throws Exception {
        // Generate key pair
        KeyPair keyPair = generateRSAKeyPair();

        // Convert keys to PEM format
        String publicKeyPEM = convertToPEM(keyPair.getPublic(), "PUBLIC KEY");
        String privateKeyPEM = convertToPEM(keyPair.getPrivate(), "PRIVATE KEY");

        // Message to sign
        String message = "hello world";

        // Sign the message
        byte[] signatureBytes = signMessage(keyPair.getPrivate(), message);

        // Encode signature in Base64
        String signatureBase64 = Base64.getEncoder().encodeToString(signatureBytes);

        // Verify the signature
        boolean isValid = verifySignature(keyPair.getPublic(), message, signatureBytes);

        // Display results
        System.out.println("Public Key (PEM):\n" + publicKeyPEM);
        System.out.println("Private Key (PEM):\n" + privateKeyPEM);
        System.out.println("Signature (Base64):\n" + signatureBase64);
        System.out.println("Signature Valid: " + isValid);
    }
}