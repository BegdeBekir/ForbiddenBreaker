package io.github.begdebekir.burp.forbiddenmapper;

import java.util.List;

/** The built-in word list: common children of admin areas and APIs (kept short so a map stays cheap). */
public final class Wordlist {
    private Wordlist() {}

    public static final List<String> BUILTIN = List.of(
            // admin UI
            "dashboard", "panel", "console", "manage", "management", "control", "system", "settings", "config",
            "configuration", "users", "user", "accounts", "account", "profile", "roles", "permissions", "groups",
            "audit", "logs", "log", "reports", "report", "export", "import", "backup", "backups", "upload", "uploads",
            "files", "download", "downloads", "database", "db", "jobs", "tasks", "queue", "cron", "cache", "sessions",
            "monitor", "monitoring", "metrics", "stats", "statistics", "analytics", "status", "info", "debug",
            "phpinfo", "server-status", "env", "internal", "private", "tools", "plugins", "modules", "templates",
            "notifications", "emails", "billing", "invoices", "orders", "customers", "tenants", "keys", "tokens",
            "secrets", "webhooks", "integrations", "search", "index", "home", "login", "logout",
            // APIs under the area
            "api", "api/users", "api/user", "api/accounts", "api/admin", "api/config", "api/settings", "api/status",
            "api/debug", "api/keys", "api/tokens", "api/logs", "api/export", "api/reports", "api/roles",
            "api/v1", "api/v1/users", "api/v1/config", "api/v1/settings", "api/v2", "api/v2/users",
            "v1", "v1/users", "v2", "graphql", "graphiql", "swagger", "swagger-ui", "swagger.json", "openapi.json",
            "api-docs", "v2/api-docs", "v3/api-docs",
            // framework endpoints
            "actuator", "actuator/health", "actuator/env", "actuator/mappings", "actuator/beans", "health",
            "healthz", "ping", "version", "config.json", "settings.json", ".env", ".git/config", "web.config",
            "test", "dev", "staging", "beta", "old", "new");
}
