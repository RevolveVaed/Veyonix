import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react-swc';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);

function collectCandidateFiles(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectCandidateFiles(full, out);
    } else if (/\.(tsx|ts|jsx|js|html)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractCandidates(rootDir: string): string[] {
  const candidates = new Set<string>();
  const files = collectCandidateFiles(path.join(rootDir, 'src'));
  const indexHtml = path.join(rootDir, 'index.html');
  if (fs.existsSync(indexHtml)) files.push(indexHtml);

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    // Split on whitespace, quotes, backticks, JSX delimiters, and commas/semicolons
    for (const token of content.split(/[\s"'`<>={},;()]+/)) {
      if (token.length >= 2 && token.length <= 160) {
        candidates.add(token);
      }
    }
  }
  return Array.from(candidates);
}

/**
 * Compiles `@import 'tailwindcss'` stylesheets via the installed Tailwind CSS v4
 * compiler API (`tailwindcss/dist/lib.js`) without requiring external PostCSS
 * bridges or lockfile modifications (T0K-FE-001).
 */
function tailwindV4Plugin(): Plugin {
  const twPkgPath = require.resolve('tailwindcss/package.json');
  const twDir = path.dirname(twPkgPath);
  const { compile } = require(path.join(twDir, 'dist/lib.js')) as {
    compile: (
      css: string,
      opts: {
        base: string;
        loadStylesheet: (
          id: string,
          base: string,
        ) => Promise<{ path: string; base: string; content: string }>;
      },
    ) => Promise<{ build: (candidates: string[]) => string }>;
  };

  let rootDir = __dirname;

  return {
    name: 'veyonix-tailwind-v4',
    enforce: 'pre',
    configResolved(config) {
      rootDir = config.root;
    },
    async transform(code, id) {
      const cleanId = id.split('?')[0];
      if (!cleanId.endsWith('.css')) return null;
      if (!/@import\s+['"]tailwindcss['"]/.test(code)) return null;

      const compiled = await compile(code, {
        base: path.dirname(cleanId),
        loadStylesheet: async (sheetId, base) => {
          if (sheetId === 'tailwindcss') {
            const entry = path.join(twDir, 'index.css');
            return { path: entry, base: twDir, content: fs.readFileSync(entry, 'utf8') };
          }
          if (sheetId.startsWith('tailwindcss/')) {
            const sub = sheetId.slice('tailwindcss/'.length);
            const resolved = path.join(twDir, sub.endsWith('.css') ? sub : `${sub}.css`);
            return { path: resolved, base: twDir, content: fs.readFileSync(resolved, 'utf8') };
          }
          const local = path.resolve(base, sheetId);
          return {
            path: local,
            base: path.dirname(local),
            content: fs.readFileSync(local, 'utf8'),
          };
        },
      });

      const css = compiled.build(extractCandidates(rootDir));
      return { code: css, map: null };
    },
    handleHotUpdate({ file, server }) {
      if (/\.(tsx|ts|jsx|js|html)$/.test(file)) {
        const cssMod = server.moduleGraph.getModuleById(
          path.resolve(rootDir, 'src/styles/globals.css'),
        );
        if (cssMod) {
          server.moduleGraph.invalidateModule(cssMod);
          return [cssMod];
        }
      }
      return undefined;
    },
  };
}

export default defineConfig({
  plugins: [tailwindV4Plugin(), react()],
  resolve: {
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.json'],
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    target: 'esnext',
    outDir: 'dist',
  },
  server: {
    port: Number(process.env.VITE_PORT || 5173),
    open: false,
    proxy: {
      '/api': {
        target: process.env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
      '/ws': {
        target: process.env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:3000',
        ws: true,
        changeOrigin: true,
      },
    },
  },
});
