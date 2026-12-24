import firebaseSecurityRules from "@firebase/eslint-plugin-security-rules";

export default [
  {
    ignores: ["dist/**/*", "node_modules/**/*", ".aistudio/**/*"],
  },
  {
    ...firebaseSecurityRules.configs["flat/recommended"],
    rules: {
      ...firebaseSecurityRules.configs["flat/recommended"].rules,
      "@firebase/security-rules/no-open-reads": "error",
    },
  },
];
