package dev.velora.app;

import dev.velora.framework.database.DatabaseManager;
import dev.velora.framework.http.VeloraApp;
import dev.velora.framework.security.Security;

import java.time.Instant;
import java.util.*;

/** Bootstraps Velora Java routes, policies, seed data, and Craft CLI. */
public class StarterApp {
    public static VeloraApp create(String appKey) {
        VeloraApp app = new VeloraApp(appKey);
        var users = new DatabaseManager.Model(app.db, "users", Set.of("password"), false);
        var posts = new DatabaseManager.Model(app.db, "posts", Set.of(), true);

        app.gate.policy("post", "update", (u, p) -> u != null && p != null && ("admin".equals(u.get("role")) || Objects.equals(String.valueOf(u.get("id")), String.valueOf(p.get("user_id")))));
        app.gate.policy("post", "delete", (u, p) -> u != null && p != null && ("admin".equals(u.get("role")) || Objects.equals(String.valueOf(u.get("id")), String.valueOf(p.get("user_id")))));

        app.route("GET", "/", "home", false, _r -> VeloraApp.Response.html(200,
                "<!doctype html><html><body style=\"font-family:system-ui;max-width:760px;margin:48px auto\">"
                + "<h1>Velora Java 21 Enterprise Framework</h1>"
                + "<p>Powered by Java 21 Virtual Threads, IoC Container, Sanctum/JWT Auth & OpenAPI 3.1.</p>"
                + "<p><a href=\"/docs\">OpenAPI Docs (/docs)</a> · <a href=\"/health\">Health</a></p></body></html>"));

        app.route("GET", "/health", "health", false, _r ->
                VeloraApp.Response.json(200, Map.of("status", "ok", "runtime", "java-21-virtual-threads", "timestamp", Instant.now().toString())));

        app.route("POST", "/api/auth/register", "api.auth.register", false, req -> {
            Map<String, String> data = req.jsonBody();
            Map<String, List<String>> errs = new LinkedHashMap<>();
            if (data.getOrDefault("name", "").length() < 2) errs.put("name", List.of("The name must be at least 2 characters."));
            if (!data.getOrDefault("email", "").contains("@")) errs.put("email", List.of("The email must be a valid email address."));
            if (data.getOrDefault("password", "").length() < 6) errs.put("password", List.of("The password must be at least 6 characters."));
            if (!errs.isEmpty()) return VeloraApp.Response.json(422, Map.of("message", "The given data was invalid.", "errors", errs));

            if (users.query().where("email", data.get("email")).first().isPresent()) {
                return VeloraApp.Response.json(422, Map.of("message", "The given data was invalid.", "errors", Map.of("email", List.of("The email has already been taken."))));
            }
            var user = users.create(Map.of(
                    "name", data.get("name"),
                    "email", data.get("email"),
                    "password", Security.hashPassword(data.get("password")),
                    "role", "member"
            ));
            String token = app.auth.issueToken(user, "api-token");
            return VeloraApp.Response.json(201, Map.of("user", users.sanitize(user), "token", token));
        });

        app.route("POST", "/api/auth/login", "api.auth.login", false, req -> {
            Map<String, String> data = req.jsonBody();
            var opt = app.auth.attempt(data.getOrDefault("email", ""), data.getOrDefault("password", ""));
            if (opt.isEmpty()) return VeloraApp.Response.json(401, Map.of("message", "Invalid credentials."));
            String token = app.auth.issueToken(opt.get(), "api-token");
            return VeloraApp.Response.json(200, Map.of("user", users.sanitize(opt.get()), "token", token));
        });

        app.route("GET", "/api/posts", "posts.index", false, _r ->
                VeloraApp.Response.json(200, Map.of("data", posts.query().where("published", true).latest("id").get())));

        app.route("GET", "/api/posts/{post}", "posts.show", false, req -> {
            var opt = posts.find(req.params.get("post"));
            return opt.map(p -> VeloraApp.Response.json(200, Map.of("data", p)))
                    .orElseGet(() -> VeloraApp.Response.json(404, Map.of("message", "Resource not found.")));
        });

        app.route("POST", "/api/posts", "posts.store", true, req -> {
            Map<String, String> data = req.jsonBody();
            if (data.getOrDefault("title", "").length() < 3) {
                return VeloraApp.Response.json(422, Map.of("message", "The given data was invalid.", "errors", Map.of("title", List.of("The title must be at least 3 characters."))));
            }
            var created = posts.create(Map.of(
                    "user_id", req.user.get("id"),
                    "title", data.get("title"),
                    "body", data.getOrDefault("body", ""),
                    "published", true
            ));
            return VeloraApp.Response.json(201, Map.of("data", created));
        });

        app.route("PUT", "/api/posts/{post}", "posts.update", true, req -> {
            var opt = posts.find(req.params.get("post"));
            if (opt.isEmpty()) return VeloraApp.Response.json(404, Map.of("message", "Resource not found."));
            if (!app.gate.allows(req.user, "update", "post", opt.get())) {
                return VeloraApp.Response.json(403, Map.of("message", "This action is unauthorized."));
            }
            Map<String, String> data = req.jsonBody();
            Map<String, Object> updates = new LinkedHashMap<>();
            if (data.containsKey("title")) updates.put("title", data.get("title"));
            if (data.containsKey("body")) updates.put("body", data.get("body"));
            return VeloraApp.Response.json(200, Map.of("data", posts.updateById(opt.get().get("id"), updates)));
        });

        app.route("DELETE", "/api/posts/{post}", "posts.destroy", true, req -> {
            var opt = posts.find(req.params.get("post"));
            if (opt.isEmpty()) return VeloraApp.Response.json(404, Map.of("message", "Resource not found."));
            if (!app.gate.allows(req.user, "delete", "post", opt.get())) {
                return VeloraApp.Response.json(403, Map.of("message", "This action is unauthorized."));
            }
            posts.delete(opt.get().get("id"));
            return VeloraApp.Response.noContent();
        });

        return app;
    }

    public static void main(String[] args) throws Exception {
        String cmd = args.length == 0 ? "list" : args[0];
        VeloraApp app = create("base64:dmVsb3JhLWphdmEtMjEtdnQtMzItYnl0ZS1zZWNyZXQ=");
        switch (cmd) {
            case "route:list" -> app.routes().forEach(r -> System.out.printf("%-8s %-24s %s%n", r.method(), r.uri(), r.name()));
            case "serve" -> {
                int port = app.start(8080);
                System.out.println("Velora Java 21 (Virtual Threads) running at http://127.0.0.1:" + port);
                Thread.currentThread().join();
            }
            default -> System.out.println("Velora Java Craft CLI: list | route:list | serve");
        }
    }
}
