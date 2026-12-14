package dev.velora.framework.http;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.velora.framework.container.Container;
import dev.velora.framework.database.DatabaseManager;
import dev.velora.framework.security.Security;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Velora Java 21 Virtual Threads HTTP Engine, Router, JSON serializer, and OpenAPI server. */
public class VeloraApp extends Container {
    public record Response(int status, String contentType, String body) {
        public static Response json(int status, Object data) {
            return new Response(status, "application/json; charset=utf-8", toJson(data));
        }
        public static Response html(int status, String html) {
            return new Response(status, "text/html; charset=utf-8", html);
        }
        public static Response noContent() {
            return new Response(204, "text/plain; charset=utf-8", "");
        }
    }

    public static class Request {
        public final String method;
        public final String path;
        public final Map<String, String> headers;
        public final Map<String, String> params = new LinkedHashMap<>();
        public final String rawBody;
        public Map<String, Object> user;

        public Request(String method, String path, Map<String, String> headers, String rawBody) {
            this.method = method;
            this.path = path;
            this.headers = headers;
            this.rawBody = rawBody;
        }

        public Map<String, String> jsonBody() {
            return parseFlatJson(rawBody);
        }

        public String bearerToken() {
            String auth = headers.getOrDefault("authorization", "");
            return auth.startsWith("Bearer ") ? auth.substring(7).trim() : "";
        }
    }

    @FunctionalInterface
    public interface Handler {
        Response handle(Request req) throws Exception;
    }

    public record RouteDef(String method, String uri, String name, boolean auth, Handler handler) {}

    public final DatabaseManager db = new DatabaseManager();
    public final Security.AuthManager auth;
    public final Security.Gate gate = new Security.Gate();
    public final Security.Encrypter crypt;
    private final List<RouteDef> routes = new ArrayList<>();
    private HttpServer server;

    public VeloraApp(String appKey) {
        this.auth = new Security.AuthManager(db, appKey);
        this.crypt = new Security.Encrypter(appKey);

        db.createTable("users");
        db.createTable("posts");
        db.createTable("personal_access_tokens");

        route("GET", "/openapi.json", "openapi", false, _r -> Response.json(200, openApiSpec()));
        route("GET", "/docs", "docs", false, _r -> Response.html(200,
                "<!doctype html><html><body style=\"font-family:system-ui;max-width:860px;margin:40px auto\">"
                + "<h1>Velora Java 21 (Virtual Threads) — OpenAPI 3.1</h1>"
                + "<p><a href=\"/openapi.json\">/openapi.json</a></p>"
                + "<pre id=\"s\"></pre><script>fetch('/openapi.json').then(r=>r.json()).then(d=>s.textContent=JSON.stringify(d,null,2))</script></body></html>"));
    }

    public void route(String method, String uri, String name, boolean requireAuth, Handler handler) {
        routes.add(new RouteDef(method.toUpperCase(), uri, name, requireAuth, handler));
    }

    public List<RouteDef> routes() {
        return Collections.unmodifiableList(routes);
    }

    public int start(int port) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        // Java 21 Virtual Threads executor: lightweight thread per request
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", this::handleExchange);
        server.start();
        return server.getAddress().getPort();
    }

    public void stop() {
        if (server != null) server.stop(0);
    }

    private void handleExchange(HttpExchange ex) throws IOException {
        Response resp = runInScope(() -> {
            try {
                Map<String, String> hdrs = new HashMap<>();
                ex.getRequestHeaders().forEach((k, v) -> hdrs.put(k.toLowerCase(), v.isEmpty() ? "" : v.get(0)));
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                Request req = new Request(ex.getRequestMethod().toUpperCase(), ex.getRequestURI().getPath(), hdrs, body);
                return dispatch(req);
            } catch (Exception e) {
                return Response.json(500, Map.of("message", e.getMessage() == null ? "Server Error" : e.getMessage()));
            }
        });

        byte[] bytes = resp.body().getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", resp.contentType());
        ex.getResponseHeaders().set("X-Powered-By", "Velora-Java21-VirtualThreads");
        ex.sendResponseHeaders(resp.status(), bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
        ex.close();
    }

    public Response dispatch(Request req) throws Exception {
        String[] reqSegs = split(req.path);
        boolean pathMatched = false;
        for (RouteDef r : routes) {
            Map<String, String> params = match(split(r.uri()), reqSegs);
            if (params == null) continue;
            pathMatched = true;
            if (!r.method().equals(req.method)) continue;

            req.params.putAll(params);
            if (r.auth()) {
                var user = auth.verifyToken(req.bearerToken());
                if (user.isEmpty()) return Response.json(401, Map.of("message", "Unauthenticated."));
                req.user = user.get();
            }
            return r.handler().handle(req);
        }
        if (pathMatched) return Response.json(405, Map.of("message", "Method Not Allowed."));
        return Response.json(404, Map.of("message", "Not Found."));
    }

    public Map<String, Object> openApiSpec() {
        Map<String, Object> paths = new LinkedHashMap<>();
        for (RouteDef r : routes) {
            if (r.uri().equals("/openapi.json") || r.uri().equals("/docs")) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> ops = (Map<String, Object>) paths.computeIfAbsent(r.uri(), _k -> new LinkedHashMap<>());
            Map<String, Object> op = new LinkedHashMap<>();
            op.put("summary", r.name());
            if (r.auth()) op.put("security", List.of(Map.of("BearerAuth", List.of())));
            ops.put(r.method().toLowerCase(), op);
        }
        return Map.of("openapi", "3.1.0", "info", Map.of("title", "Velora Java 21", "version", "1.0.0"), "paths", paths);
    }

    private static String[] split(String path) {
        String c = path.replaceAll("^/+|/+$", "");
        return c.isEmpty() ? new String[0] : c.split("/");
    }

    private static Map<String, String> match(String[] routeSegs, String[] reqSegs) {
        if (routeSegs.length != reqSegs.length) return null;
        Map<String, String> params = new LinkedHashMap<>();
        for (int i = 0; i < routeSegs.length; i++) {
            String rs = routeSegs[i];
            if (rs.startsWith("{") && rs.endsWith("}")) {
                params.put(rs.substring(1, rs.length() - 1), reqSegs[i]);
            } else if (!rs.equals(reqSegs[i])) {
                return null;
            }
        }
        return params;
    }

    public static Map<String, String> parseFlatJson(String json) {
        Map<String, String> out = new LinkedHashMap<>();
        if (json == null || json.isBlank()) return out;
        Matcher m = Pattern.compile("\"([^\"]+)\"\\s*:\\s*(?:\"([^\"]*)\"|([0-9.]+|true|false))").matcher(json);
        while (m.find()) {
            out.put(m.group(1), m.group(2) != null ? m.group(2) : m.group(3));
        }
        return out;
    }

    public static String toJson(Object obj) {
        if (obj == null) return "null";
        if (obj instanceof Number || obj instanceof Boolean) return obj.toString();
        if (obj instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (var e : map.entrySet()) {
                if (!first) sb.append(",");
                sb.append("\"").append(esc(String.valueOf(e.getKey()))).append("\":").append(toJson(e.getValue()));
                first = false;
            }
            return sb.append("}").toString();
        }
        if (obj instanceof Collection<?> col) {
            StringBuilder sb = new StringBuilder("[");
            boolean first = true;
            for (var item : col) {
                if (!first) sb.append(",");
                sb.append(toJson(item));
                first = false;
            }
            return sb.append("]").toString();
        }
        return "\"" + esc(String.valueOf(obj)) + "\"";
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }
}
