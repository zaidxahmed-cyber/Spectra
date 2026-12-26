import path from "path";
import react from "@vitejs/plugin-react-swc";
import { defineConfig } from "vitest/config";

// `npm run dev` serves the pages on port 8080 and passes API calls to the Python server.
const backend = `http://127.0.0.1:${process.env.API_PORT ?? 5001}`;

export default defineConfig({
  base: "./",
  build: { outDir: "dist/spa", emptyOutDir: true },
  plugins: [react()],
  resolve: { alias: { "@": path.resolve(__dirname, "client") } },
  server: { port: 8080, proxy: { "/api": backend, "/socket.io": { target: backend, ws: true } } },
});
