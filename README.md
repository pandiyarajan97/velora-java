# Velora Java 21 Framework

**A Laravel-inspired Java 21 Virtual Threads framework with zero external runtime dependencies.**

---

## Architecture & Features

| Domain | Velora Java Class | Key Capabilities |
| :--- | :--- | :--- |
| **HTTP & Virtual Threads** | `VeloraApp` | `com.sun.net.httpserver.HttpServer` + `Executors.newVirtualThreadPerTaskExecutor()`, OpenAPI 3.1 (`/openapi.json`, `/docs`), `422` validation |
| **IoC Container** | `Container` | `bind`, `singleton`, `scoped` (`ThreadLocal` per request), circular dependency detection |
| **Database & Models** | `DatabaseManager` | Thread-safe `QueryBuilder`, `Model` (`SoftDeletes`, `Timestamps`, `hidden` sanitization) |
| **Security & Auth** | `Security` | `PBKDF2WithHmacSHA256` password hashing, `AES-256-GCM` `Encrypter`, Sanctum PAT + HS256 JWT `AuthManager`, `Gate` policies |

---

## Quick Start

```bash
cd velora-java
mvn test
mvn compile exec:java -Dexec.mainClass="dev.velora.app.StarterApp" -Dexec.args="route:list"
mvn compile exec:java -Dexec.mainClass="dev.velora.app.StarterApp" -Dexec.args="serve"
```

## Documentation

- [Developer Guide](docs/developer-guide.md)
