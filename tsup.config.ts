import { defineConfig } from 'tsup'

export default defineConfig({
    entry: {
        index: 'src/index.ts',
        'guards/index': 'src/guards/index.ts',
        'presets/index': 'src/presets/index.ts',
    },
    format: ['esm', 'cjs'],
    dts: true,
    clean: true,
    sourcemap: true,
    splitting: false,
    treeshake: true,
    target: 'node22',
    external: ['openloops', 'nanosaas'],
})
