import { defineConfig } from "vite";

export default defineConfig({
  build: {
    ssr: "server/node-build.ts",
    outDir: "dist/server",
    emptyOutDir: false,
    target: "node18",
    rollupOptions: {
      external: ["express", "cors", "dotenv"],
    },
  },
});
