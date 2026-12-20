import { defineConfig, loadEnv } from "vite";
// The Helius key stays on this machine: the dev server adds it to proxied calls,
// so it never appears in browser code. Run: HELIUS_API_KEY=... npm run dev
export default defineConfig(({ mode }) => {
// Key from the shell (HELIUS_API_KEY=... npm run dev) or from web/.env (gitignored).
const key = process.env.HELIUS_API_KEY || loadEnv(mode, process.cwd(), "").HELIUS_API_KEY || "";
if (!key) console.warn("\n!! HELIUS_API_KEY is not set: every RPC call will fail with 401. Put HELIUS_API_KEY=... in web/.env and restart.\n");
return {
  define: { global: "globalThis" },
  build: { target: "es2022" },
  esbuild: { target: "es2022" },
  optimizeDeps: { esbuildOptions: { target: "es2022" } },
  server: {
    proxy: {
      "/rpc": {
        target: "https://devnet.helius-rpc.com",
        changeOrigin: true,
        ws: true,
        rewrite: (p) => {
          const rest = p.replace(/^\/rpc/, "") || "/";
          const u = new URL(rest, "http://x");
          u.searchParams.set("api-key", key);
          return u.pathname + u.search;
        },
      },
    },
  },
};
});
