package io.github.prajwaljadhav01.purgeline;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.util.StdDateFormat;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Signs erasure certificates with Ed25519 so anyone holding the public key can check them
 * offline. The key id is a short hash of the public key.
 */
public final class CertificateSigner {

    private static final ObjectMapper JSON = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .defaultDateFormat(new StdDateFormat())
            .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true)
            .build();

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String keyId;

    private CertificateSigner(PrivateKey privateKey, PublicKey publicKey) {
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.keyId = Bytes.sha256Hex(Bytes.b64(publicKey.getEncoded())).substring(0, 16);
    }

    public static CertificateSigner generate() {
        try {
            KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            return new CertificateSigner(kp.getPrivate(), kp.getPublic());
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("Ed25519 not available", e);
        }
    }

    /** Loads a signer from base64url PKCS#8 private and X.509 public keys. */
    public static CertificateSigner fromBase64(String privatePkcs8, String publicX509) {
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            return new CertificateSigner(
                    kf.generatePrivate(new PKCS8EncodedKeySpec(Bytes.unb64(privatePkcs8))),
                    kf.generatePublic(new X509EncodedKeySpec(Bytes.unb64(publicX509))));
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("bad signer keys", e);
        }
    }

    public String privateKeyBase64() {
        return Bytes.b64(privateKey.getEncoded());
    }

    public String publicKeyBase64() {
        return Bytes.b64(publicKey.getEncoded());
    }

    public String keyId() {
        return keyId;
    }

    ErasureCertificate sign(ErasureCertificate unsigned) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(privateKey);
            s.update(canonical(unsigned.unsigned()));
            return unsigned.withSignature(Bytes.b64(s.sign()));
        } catch (GeneralSecurityException e) {
            throw new PurgelineException("could not sign certificate", e);
        }
    }

    /** Checks a certificate against a public key (base64url X.509). */
    public static boolean verify(ErasureCertificate cert, String publicX509) {
        if (cert.signature() == null) {
            return false;
        }
        try {
            PublicKey pub = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Bytes.unb64(publicX509)));
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(pub);
            s.update(canonical(cert.unsigned()));
            return s.verify(Bytes.unb64(cert.signature()));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    public static String toJson(ErasureCertificate cert) {
        try {
            return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(cert);
        } catch (Exception e) {
            throw new PurgelineException("could not write certificate", e);
        }
    }

    public static ErasureCertificate fromJson(String json) {
        try {
            return JSON.readValue(json, ErasureCertificate.class);
        } catch (Exception e) {
            throw new PurgelineException("could not read certificate", e);
        }
    }

    private static byte[] canonical(ErasureCertificate c) {
        try {
            return JSON.writeValueAsBytes(c);
        } catch (Exception e) {
            throw new PurgelineException("could not serialise certificate", e);
        }
    }
}
