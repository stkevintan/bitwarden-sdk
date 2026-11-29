import { defineConfig } from "vitest/config";

// The agent package (agent/) has its own tests and dependencies.
export default defineConfig({ test: { exclude: ["**/node_modules/**", "agent/**"] } });
