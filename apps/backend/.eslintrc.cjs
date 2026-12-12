/** @type {import('eslint').Linter.Config} */
module.exports = {
  root: true,
  extends: ['@veyonix/eslint-config/node'],
  parserOptions: {
    project: './tsconfig.json',
    tsconfigRootDir: __dirname,
  },
  rules: {
    // TypeScript compiler (tsc --noEmit) verifies path-alias module resolution
    'import/no-unresolved': 'off',
    // Allow gradual typing cleanup while forbidding new unsafe patterns where enforced
    '@typescript-eslint/no-unsafe-assignment': 'off',
    '@typescript-eslint/no-unsafe-member-access': 'off',
    '@typescript-eslint/no-unsafe-call': 'off',
    '@typescript-eslint/no-unsafe-return': 'off',
    '@typescript-eslint/no-unsafe-argument': 'off',
    '@typescript-eslint/require-await': 'off',
    '@typescript-eslint/unbound-method': 'off',
    'prettier/prettier': 'off',
    'import/order': 'off',
    '@typescript-eslint/consistent-type-imports': 'off',
    'no-process-exit': 'off',
  },
  ignorePatterns: ['dist/', 'node_modules/', 'coverage/', 'src/generated/', '*.js', '*.cjs'],
  overrides: [
    {
      files: ['tests/**/*.ts', 'prisma/**/*.ts', 'prisma.config.ts', 'vitest*.config.ts'],
      extends: ['plugin:@typescript-eslint/disable-type-checked'],
      parserOptions: {
        project: null,
      },
      rules: {
        '@typescript-eslint/no-explicit-any': 'off',
        '@typescript-eslint/no-unused-vars': [
          'error',
          { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
        ],
        'no-console': 'off',
      },
    },
  ],
};
