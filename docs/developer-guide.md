# Velora Java 21 — Developer Guide

## Overview
Velora Java runs on **Java 21 LTS Virtual Threads** (`Executors.newVirtualThreadPerTaskExecutor()`), pairing lightweight concurrency with Laravel's `Container`, `DatabaseManager` + `Model`, `AuthManager`, `Gate` policies, `AES-256-GCM` encryption, and automatic `/openapi.json` & `/docs` generation.

## Running Tests & Server
```bash
cd velora-java
mvn test
mvn compile exec:java -Dexec.mainClass="dev.velora.app.StarterApp" -Dexec.args="serve"
```
