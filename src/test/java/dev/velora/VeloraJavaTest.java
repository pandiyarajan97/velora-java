package dev.velora;

import dev.velora.app.StarterApp;
import dev.velora.framework.http.VeloraApp;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.junit.jupiter.api.Assertions.*;

public class VeloraJavaTest {
    @Test
    void testIoCEncryptionAndFullStackVirtualThreadHTTP() throws Exception {
        VeloraApp app = StarterApp.create("test-secret-key-32-bytes-minimum");

        // 1. IoC Container Scoped & Circular detection
        app.scoped("reqId", _c -> java.util.UUID.randomUUID().toString());
        String s1 = app.runInScope(() -> {
            String a = app.make("reqId", String.class);
            String b = app.make("reqId", String.class);
            assertEquals(a, b);
            return a;
        });
        String s2 = app.runInScope(() -> app.make("reqId", String.class));
        assertNotEquals(s1, s2);

        // 2. AES-256-GCM Encryption
        String sealed = app.crypt.encrypt("velora-java-21");
        assertEquals("velora-java-21", app.crypt.decrypt(sealed));

        // 3. Full-stack Virtual Threads HTTP Server
        int port = app.start(0);
        try {
            HttpClient client = HttpClient.newHttpClient();
            String base = "http://127.0.0.1:" + port;

            var health = client.send(HttpRequest.newBuilder(URI.create(base + "/health")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());
            assertTrue(health.body().contains("java-21-virtual-threads"));

            var spec = client.send(HttpRequest.newBuilder(URI.create(base + "/openapi.json")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, spec.statusCode());
            assertTrue(spec.body().contains("3.1.0"));

            // Validation 422
            var badReg = client.send(HttpRequest.newBuilder(URI.create(base + "/api/auth/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"name\":\"A\",\"email\":\"bad\",\"password\":\"12\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(422, badReg.statusCode());

            // Register Ada
            var reg = client.send(HttpRequest.newBuilder(URI.create(base + "/api/auth/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"name\":\"Ada Lovelace\",\"email\":\"ada@velora.dev\",\"password\":\"secret123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(201, reg.statusCode());
            String token = VeloraApp.parseFlatJson(reg.body()).get("token");
            assertNotNull(token);

            // Create Post
            var post = client.send(HttpRequest.newBuilder(URI.create(base + "/api/posts"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + token)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"title\":\"Virtual Threads in Java 21\",\"body\":\"Fast Laravel-inspired API.\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(201, post.statusCode());
            assertTrue(post.body().contains("Virtual Threads in Java 21"));

            // Register Bob & check 403 policy enforcement
            var bob = client.send(HttpRequest.newBuilder(URI.create(base + "/api/auth/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"name\":\"Bob\",\"email\":\"bob@velora.dev\",\"password\":\"secret123\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            String bobToken = VeloraApp.parseFlatJson(bob.body()).get("token");

            var hijack = client.send(HttpRequest.newBuilder(URI.create(base + "/api/posts/1"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + bobToken)
                    .PUT(HttpRequest.BodyPublishers.ofString("{\"title\":\"Hijacked\"}"))
                    .build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(403, hijack.statusCode());

            // Soft Delete by Ada
            var del = client.send(HttpRequest.newBuilder(URI.create(base + "/api/posts/1"))
                    .header("Authorization", "Bearer " + token)
                    .DELETE().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(204, del.statusCode());
        } finally {
            app.stop();
        }
    }
}
