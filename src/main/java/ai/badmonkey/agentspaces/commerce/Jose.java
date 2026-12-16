/*
 * Copyright 2026 Bad Monkey, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ai.badmonkey.agentspaces.commerce;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The part of JOSE the mandates and entitlements use, as a wire-compatible facade over Nimbus JOSE + JWT (ES256)
 * and Java 21's standard Ed25519 JCA provider (EdDSA / RFC 8037 OKP JWKs): compact ES256 and EdDSA JWTs, the
 * base64url of RFC 4648 §5, the SHA-256 digest AP2 bindings use, RFC 7638 JWK thumbprints, and P-256 / Ed25519
 * public keys as and from RFC 7517 / RFC 8037 JWKs. Signing needs a private key the caller holds; this class keeps none.
 */
public final class Jose {

    public static final String ES256 = "ES256";
    public static final String EDDSA = "EdDSA";

    private Jose() {
    }

    /** A parsed compact JWT: the header and payload as maps, the signed bytes, the signature; the compact form it came from. */
    public record Jwt(Map<String, Object> header, Map<String, Object> payload, byte[] signingInput, byte[] signature, String compact) {
        public Jwt {
            header = header == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(header));
            payload = payload == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(payload));
            signingInput = signingInput == null ? new byte[0] : Arrays.copyOf(signingInput, signingInput.length);
            signature = signature == null ? new byte[0] : Arrays.copyOf(signature, signature.length);
        }

        public String kid() {
            return header.get("kid") == null ? "" : String.valueOf(header.get("kid"));
        }

        public String alg() {
            return header.get("alg") == null ? "" : String.valueOf(header.get("alg"));
        }

        public String typ() {
            return header.get("typ") == null ? "" : String.valueOf(header.get("typ"));
        }
    }

    public static String base64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] fromBase64url(String s) {
        if (s == null) {
            throw new IllegalArgumentException("base64url input must not be null");
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("non-base64url character in input");
            }
        }
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invalid base64url encoding: " + e.getMessage(), e);
        }
        if (!base64url(decoded).equals(s)) {
            throw new IllegalArgumentException("non-canonical base64url encoding");
        }
        return decoded;
    }

    public static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The base64url SHA-256 of a string's UTF-8 bytes: how AP2 binds a mandate to a checkout JWT. */
    public static String digest(String s) {
        return base64url(sha256(s.getBytes(StandardCharsets.UTF_8)));
    }

    /** A compact ES256 JWT over {@code payload} with {@code header} ({@code alg} and {@code typ} filled when absent). */
    public static String sign(Map<String, Object> header, Map<String, Object> payload, PrivateKey key) {
        if (key instanceof EdECPrivateKey ed) {
            return signEd25519(header, payload, ed);
        }
        if (!(key instanceof ECPrivateKey ec)) {
            throw new IllegalArgumentException("ES256 signs with a P-256 private key (or use Ed25519 for EdDSA)");
        }
        Map<String, Object> h = new LinkedHashMap<>(header);
        Object explicitAlg = h.get("alg");
        if (explicitAlg != null && !ES256.equals(explicitAlg)) {
            throw new IllegalArgumentException("ES256 cannot sign header with alg=" + explicitAlg);
        }
        h.put("alg", ES256);
        h.putIfAbsent("typ", "JWT");
        try {
            JWSObject jws = new JWSObject(JWSHeader.parse(h), new Payload(Json.write(payload)));
            jws.sign(new ECDSASigner(ec));
            return jws.serialize();
        } catch (ParseException e) {
            throw new IllegalArgumentException("the header does not read as a JWS header: " + e.getMessage(), e);
        } catch (JOSEException e) {
            throw new IllegalStateException("cannot sign: " + e.getMessage(), e);
        }
    }

    /** A compact EdDSA (Ed25519, RFC 8037) JWT over {@code payload} with {@code header}. */
    public static String signEd25519(Map<String, Object> header, Map<String, Object> payload, PrivateKey key) {
        if (!(key instanceof EdECPrivateKey ed)
                || !NamedParameterSpec.ED25519.getName().equalsIgnoreCase(ed.getParams().getName())) {
            throw new IllegalArgumentException("EdDSA signs with an Ed25519 private key");
        }
        Map<String, Object> h = new LinkedHashMap<>(header);
        Object explicitAlg = h.get("alg");
        if (explicitAlg != null && !EDDSA.equals(explicitAlg)) {
            throw new IllegalArgumentException("EdDSA cannot sign header with alg=" + explicitAlg);
        }
        h.put("alg", EDDSA);
        h.putIfAbsent("typ", "JWT");
        String encodedHeader = base64url(Json.write(h).getBytes(StandardCharsets.UTF_8));
        String encodedPayload = base64url(Json.write(payload).getBytes(StandardCharsets.UTF_8));
        String signingInput = encodedHeader + "." + encodedPayload;
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(key);
            sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + base64url(sig.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot sign Ed25519 JWT: " + e.getMessage(), e);
        }
    }

    /** Parses a compact JWT without verifying it, enforcing strict canonical unpadded Base64URL segments. */
    public static Jwt parse(String compact) {
        if (compact == null) {
            throw new IllegalArgumentException("a compact JWT has three parts");
        }
        int dot1 = compact.indexOf('.');
        int dot2 = dot1 < 0 ? -1 : compact.indexOf('.', dot1 + 1);
        if (dot1 <= 0 || dot2 <= dot1 + 1 || dot2 >= compact.length() - 1 || compact.indexOf('.', dot2 + 1) >= 0) {
            throw new IllegalArgumentException("a compact JWT has three parts");
        }
        String headerPart = compact.substring(0, dot1);
        String payloadPart = compact.substring(dot1 + 1, dot2);
        String sigPart = compact.substring(dot2 + 1);
        try {
            byte[] headerBytes = fromBase64url(headerPart);
            byte[] payloadBytes = fromBase64url(payloadPart);
            byte[] signatureBytes = fromBase64url(sigPart);
            Map<String, Object> header = Json.readObject(new String(headerBytes, StandardCharsets.UTF_8));
            Map<String, Object> payload = Json.readObject(new String(payloadBytes, StandardCharsets.UTF_8));
            byte[] signingInput = (headerPart + "." + payloadPart).getBytes(StandardCharsets.US_ASCII);
            return new Jwt(header, payload, signingInput, signatureBytes, compact);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the JWT does not parse: " + e.getMessage(), e);
        }
    }

    /** Whether the JWT's ES256 or EdDSA (Ed25519) signature verifies under {@code key}. */
    public static boolean verify(Jwt jwt, PublicKey key) {
        if (jwt == null || key == null) {
            return false;
        }
        // RFC 7515 §4.1.11 / RFC 7797: uniformly reject unrecognized critical ("crit") extensions and unencoded b64:false
        if (jwt.header().containsKey("crit") || Boolean.FALSE.equals(jwt.header().get("b64"))) {
            return false;
        }
        if (ES256.equals(jwt.alg())) {
            if (!(key instanceof ECPublicKey ec)) {
                return false;
            }
            try {
                return JWSObject.parse(jwt.compact()).verify(new ECDSAVerifier(ec));
            } catch (ParseException | JOSEException e) {
                return false;
            }
        }
        if (EDDSA.equals(jwt.alg())) {
            if (!(key instanceof EdECPublicKey ed)
                    || !NamedParameterSpec.ED25519.getName().equalsIgnoreCase(ed.getParams().getName())) {
                return false;
            }
            try {
                Signature sig = Signature.getInstance("Ed25519");
                sig.initVerify(ed);
                sig.update(jwt.signingInput());
                return sig.verify(jwt.signature());
            } catch (GeneralSecurityException e) {
                return false;
            }
        }
        return false;
    }

    /** A fresh P-256 key pair (for a vault to keep, or a test). */
    public static KeyPair generateP256() {
        try {
            return new ECKeyGenerator(Curve.P_256).generate().toKeyPair();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A fresh Ed25519 key pair (RFC 8037 OKP / AgentSpaces native peer signing curve). */
    public static KeyPair generateEd25519() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A P-256 public key as an RFC 7517 JWK map ({@code kty}, {@code crv}, {@code x}, {@code y}, {@code kid}, {@code alg}, {@code use}), in that order. */
    public static Map<String, Object> toJwk(ECPublicKey key, String kid) {
        ECKey ec = new ECKey.Builder(Curve.P_256, key).keyID(kid).algorithm(JWSAlgorithm.ES256).keyUse(KeyUse.SIGNATURE).build();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", ec.getX().toString());
        jwk.put("y", ec.getY().toString());
        jwk.put("kid", kid);
        jwk.put("alg", ES256);
        jwk.put("use", "sig");
        return jwk;
    }

    /** An Ed25519 public key as an RFC 8037 OKP JWK map ({@code kty}, {@code crv}, {@code x}, {@code kid}, {@code alg}, {@code use}). */
    public static Map<String, Object> toOkpJwk(EdECPublicKey key, String kid) {
        Objects.requireNonNull(key, "key");
        if (!NamedParameterSpec.ED25519.getName().equalsIgnoreCase(key.getParams().getName())) {
            throw new IllegalArgumentException("only Ed25519 OKP keys are supported, got " + key.getParams().getName());
        }
        byte[] raw = encodeEd25519Point(key.getPoint());
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "OKP");
        jwk.put("crv", "Ed25519");
        jwk.put("x", base64url(raw));
        jwk.put("kid", kid);
        jwk.put("alg", EDDSA);
        jwk.put("use", "sig");
        return jwk;
    }

    /** The P-256 public key an RFC 7517 JWK map names. */
    public static ECPublicKey fromJwk(Map<String, ?> jwk) {
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
            throw new IllegalArgumentException("the JWK is not a P-256 EC key");
        }
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) jwk;
            return ECKey.parse(map).toECPublicKey();
        } catch (ParseException | JOSEException e) {
            throw new IllegalArgumentException("the JWK does not read as a P-256 key: " + e.getMessage(), e);
        }
    }

    /** The Ed25519 public key an RFC 8037 OKP JWK map names. */
    public static EdECPublicKey fromOkpJwk(Map<String, ?> jwk) {
        if (!"OKP".equals(jwk.get("kty")) || !"Ed25519".equals(jwk.get("crv"))) {
            throw new IllegalArgumentException("the JWK is not an Ed25519 OKP key");
        }
        Object xObj = jwk.get("x");
        if (xObj == null || String.valueOf(xObj).isBlank()) {
            throw new IllegalArgumentException("the Ed25519 JWK is missing x");
        }
        byte[] raw = fromBase64url(String.valueOf(xObj));
        if (raw.length != 32) {
            throw new IllegalArgumentException("an Ed25519 public key is 32 bytes, got " + raw.length);
        }
        try {
            EdECPoint point = decodeEd25519Point(raw);
            return (EdECPublicKey) KeyFactory.getInstance("Ed25519")
                    .generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, point));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("the JWK does not read as an Ed25519 key: " + e.getMessage(), e);
        }
    }

    /** Parses either a P-256 EC JWK or an Ed25519 OKP JWK. */
    public static PublicKey fromAnyJwk(Map<String, ?> jwk) {
        if ("OKP".equals(jwk.get("kty"))) {
            return fromOkpJwk(jwk);
        }
        return fromJwk(jwk);
    }

    /** RFC 7638 JWK SHA-256 thumbprint for a P-256 EC or Ed25519 OKP JWK (for binding commerce JWKs to peer identities). */
    public static String jwkThumbprint(Map<String, ?> jwk) {
        if (jwk == null) {
            throw new IllegalArgumentException("jwk must not be null");
        }
        Map<String, Object> canonical = new LinkedHashMap<>();
        if ("EC".equals(jwk.get("kty"))) {
            canonical.put("crv", requireJwkField(jwk, "crv"));
            canonical.put("kty", "EC");
            canonical.put("x", requireJwkField(jwk, "x"));
            canonical.put("y", requireJwkField(jwk, "y"));
        } else if ("OKP".equals(jwk.get("kty"))) {
            canonical.put("crv", requireJwkField(jwk, "crv"));
            canonical.put("kty", "OKP");
            canonical.put("x", requireJwkField(jwk, "x"));
        } else {
            throw new IllegalArgumentException("unsupported JWK kty for thumbprint: " + jwk.get("kty"));
        }
        return digest(Json.write(canonical));
    }

    private static Object requireJwkField(Map<String, ?> jwk, String field) {
        Object v = jwk.get(field);
        if (v == null || String.valueOf(v).isBlank()) {
            throw new IllegalArgumentException("JWK is missing required field: " + field);
        }
        return v;
    }

    private static byte[] encodeEd25519Point(EdECPoint point) {
        byte[] yBigEndian = point.getY().toByteArray();
        byte[] out = new byte[32];
        // Reverse big-endian positive integer into little-endian 32-byte RFC 8032 representation
        int srcEnd = yBigEndian.length;
        int dst = 0;
        for (int i = srcEnd - 1; i >= 0 && dst < 32; i--) {
            out[dst++] = yBigEndian[i];
        }
        if (point.isXOdd()) {
            out[31] |= (byte) 0x80;
        }
        return out;
    }

    private static EdECPoint decodeEd25519Point(byte[] raw) {
        byte[] copy = Arrays.copyOf(raw, 32);
        boolean xOdd = (copy[31] & 0x80) != 0;
        copy[31] &= 0x7F;
        byte[] bigEndian = new byte[32];
        for (int i = 0; i < 32; i++) {
            bigEndian[i] = copy[31 - i];
        }
        return new EdECPoint(xOdd, new BigInteger(1, bigEndian));
    }
}
