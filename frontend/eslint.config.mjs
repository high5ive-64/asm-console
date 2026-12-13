// ESLint: the checks tsc can't make. Hook rules first, then a few correctness rules.
// `npm run lint`; gates CI. See DEV.md#checks.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import reactHooks from 'eslint-plugin-react-hooks';
import globals from 'globals';

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'coverage/**', 'src/demo_snapshot.json', 'e2e/.demo/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['src/**/*.{ts,tsx}'],
    languageOptions: { globals: globals.browser },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
      // src/api.ts is the one data seam: every request goes through it (CSRF, errors, the demo stub).
      'no-restricted-globals': ['error', { name: 'fetch', message: 'Call the backend through src/api.ts.' }],
    },
  },
  {
    // The seam itself, and the demo, which load their static snapshots without a backend.
    files: ['src/api.ts', 'src/pages/Demo.tsx', 'src/demoCompanies.ts'],
    rules: { 'no-restricted-globals': 'off' },
  },
  {
    files: ['e2e/**/*.{ts,mjs}', '*.{mjs,ts}', '.dependency-cruiser.cjs'],
    languageOptions: { globals: globals.node },
  },
);
