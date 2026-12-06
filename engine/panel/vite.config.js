import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// El panel habla con el motor en el mismo origen (proxy): sin CORS.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { port: Number(process.env.PANEL_PORT || 5173), proxy: { "/v1": process.env.ADUANA_API || "http://127.0.0.1:8000", "/health": process.env.ADUANA_API || "http://127.0.0.1:8000" } },
});
