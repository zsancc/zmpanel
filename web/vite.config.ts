import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'
import { readdirSync, realpathSync, unlinkSync } from 'node:fs'
import path from 'node:path'

export default defineConfig({
  plugins: [
    vue(),
    tailwindcss(),
    {
      name: 'check-embedded-files',
      apply: 'build',
      writeBundle({ dir }, bundle) {
        // rust-embed 会打包整个输出目录，旧版本中未被引用的资源也会一并发布。
        if (!dir) this.error('未指定前端构建输出目录')
        const dist = path.join(realpathSync(__dirname), 'dist')
        const checkDir = (prefix: string) => {
          const folder = path.join(dir, prefix)
          for (const entry of readdirSync(folder, { withFileTypes: true })) {
            const file = prefix + entry.name
            if (entry.isDirectory()) {
              checkDir(file + '/')
            } else if (entry.isFile() && !Object.hasOwn(bundle, file)
              && /^assets\/[^/]+-[\w-]{8}\.(js|css)$/.test(file)
              && realpathSync(folder) === path.join(dist, 'assets')) {
              // 部分 Windows 环境中 Vite 的递归清空会静默留下旧文件。
              unlinkSync(path.join(folder, entry.name))
            } else if (!entry.isFile() || !Object.hasOwn(bundle, file)) {
              this.error('输出目录含本次构建以外的文件，请清空前端构建目录后重试')
            }
          }
        }
        checkDir('')
      },
    },
  ],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
    },
  },
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/echarts') || id.includes('node_modules/zrender')) {
            return 'echarts'
          }
          if (id.includes('node_modules/@codemirror') || id.includes('node_modules/@lezer')) {
            return 'codemirror'
          }
          if (id.includes('node_modules/@xterm')) {
            return 'xterm'
          }
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:18080',
        changeOrigin: true,
        ws: true,
      },
    },
  },
})
