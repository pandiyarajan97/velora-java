package dev.velora.framework.security;

import dev.velora.framework.database.DatabaseManager;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiPredicate;

/** PBKDF2 password hashing, AES-256-GCM encryption, Sanctum PAT + HS256 JWT Auth, and Gate Policies. */
public class Security {
    private static final SecureRandom RNG = new SecureRandom();

    public static String hashPassword(String plain) {
        try {
            byte[] salt = new byte[16];
            RNG.nextBytes(salt);
            PBEKeySpec spec = new PBEKeySpec(plain.toCharArray(), salt, 12000, 256);
            byte[] dk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return "pbkdf2$" + HexFormat.of().formatHex(salt) + "$" + HexFormat.of().formatHex(dk);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static boolean checkPassword(String plain, String stored) {
        try {
            String[] parts = stored.split("\\$");
            if (parts.length != 3 || !"pbkdf2".equals(parts[0])) return false;
            byte[] salt = HexFormat.of().parseHex(parts[1]);
            byte[] expected = HexFormat.of().parseHex(parts[2]);
            PBEKeySpec spec = new PBEKeySpec(plain.toCharArray(), salt, 12000, expected.length * 8);
            byte[] actual = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return MessageDigest.isEqual(actual, expected);
        } catch (Exception e) {
            return false;
        }
    }

    public static class Encrypter {
        private final SecretKeySpec keySpec;

        public Encrypter(String rawKey) {
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(rawKey.getBytes(StandardCharsets.UTF_8));
                this.keySpec = new SecretKeySpec(hash, "AES");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        public String encrypt(String plaintext) {
            try {
                byte[] iv = new byte[12];
                RNG.nextBytes(iv);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
                byte[] ct = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
                byte[] out = new byte[iv.length + ct.length];
                System.arraycopy(iv, 0, out, 0, iv.length);
                System.arraycopy(ct, 0, out, iv.length, ct.length);
                return Base64.getEncoder().encodeToString(out);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        public String decrypt(String payload) {
            try {
                byte[] raw = Base64.getDecoder().decode(payload);
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, raw, 0, 12));
                return new String(c.doFinal(raw, 12, raw.length - 12), StandardCharsets.UTF_8);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }

    public static class Gate {
        private final Map<String, Map<String, BiPredicate<Map<String, Object>, Map<String, Object>>>> policies = new ConcurrentHashMap<>();

        public void policy(String resource, String ability, BiPredicate<Map<String, Object>, Map<String, Object>> fn) {
            policies.computeIfAbsent(resource, _k -> new ConcurrentHashMap<>()).put(ability, fn);
        }

        public boolean allows(Map<String, Object> user, String ability, String resource, Map<String, Object> target) {
            var fn = policies.getOrDefault(resource, Map.of()).get(ability);
            return fn != null && fn.test(user, target);
        }
    }

    public static class AuthManager {
        private final DatabaseManager db;
        private final byte[] secret;

        public AuthManager(DatabaseManager db, String appKey) {
            this.db = db;
            try {
                this.secret = MessageDigest.getInstance("SHA-256").digest(appKey.getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        public Optional<Map<String, Object>> attempt(String email, String password) {
            return db.table("users").where("email", email).first()
                    .filter(u -> checkPassword(password, String.valueOf(u.get("password"))));
        }

        public String issueToken(Map<String, Object> user, String name) {
            byte[] raw = new byte[24];
            RNG.nextBytes(raw);
            String plain = HexFormat.of().formatHex(raw);
            String hash = sha256Hex(plain);
            Map<String, Object> pat = db.table("personal_access_tokens").insert(Map.of(
                    "user_id", user.get("id"),
                    "name", name,
                    "token", hash,
                    "created_at", Instant.now().toString()
            ));
            return pat.get("id") + "|" + plain;
        }

        public Optional<Map<String, Object>> verifyToken(String bearer) {
            if (bearer == null) return Optional.empty();
            String token = bearer.replaceFirst("(?i)^Bearer\\s+", "").trim();
            if (!token.contains("|")) return Optional.empty();
            String[] parts = token.split("\\|", 2);
            String hash = sha256Hex(parts[1]);
            return db.table("personal_access_tokens")
                    .where("id", parts[0])
                    .where("token", hash)
                    .first()
                    .flatMap(pat -> db.table("users").where("id", pat.get("user_id")).first());
        }

        public String issueJwt(Object subjectId, long ttlSeconds) {
            try {
                String hdr = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
                long exp = Instant.now().getEpochSecond() + ttlSeconds;
                String pay = Base64.getUrlEncoder().withoutPadding().encodeToString(("{\"sub\":\"" + subjectId + "\",\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8));
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(secret, "HmacSHA256"));
                String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal((hdr + "." + pay).getBytes(StandardCharsets.UTF_8)));
                return hdr + "." + pay + "." + sig;
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        private static String sha256Hex(String s) {
            try {
                return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }
}
