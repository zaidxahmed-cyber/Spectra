import { defineConfig, Plugin } from "vite";
import react from "@vitejs/plugin-react-swc";
import path from "path";
import { createServer } from "./server";

// https://vitejs.dev/config/
export default defineConfig(({ mode }) => ({
  // Use relative paths for Electron compatibility
  base: "./",
  
  server: {
    host: "::",
    port: 8080,
    strictPort: false,
    fs: {
      allow: [
        ".",                                      // allow project root
        path.resolve(__dirname),                  // allow config directory
        path.resolve(__dirname, "public"),        // allow public folder
        path.resolve(__dirname, "client"),        // allow client
        path.resolve(__dirname, "shared"),        // allow shared
        path.resolve(__dirname, "server"),        // allow server
      ],
      deny: [".env", ".env.*", "*.{crt,pem}", "**/.git/**"],
    },
  },

  build: {
    outDir: "dist/spa",
  },

  plugins: [react(), expressPlugin()],

  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./client"),
      "@shared": path.resolve(__dirname, "./shared"),
    },
  },
}));

function expressPlugin(): Plugin {
  return {
    name: "express-plugin",
    apply: "serve",
    configureServer(server) {
      const app = createServer();
      server.middlewares.use(app);
    },
  };
}
