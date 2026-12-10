// typescript-eslint parses with TypeScript's JS API, which TypeScript 7 (native) no longer ships.
// Give the lint packages their own TypeScript 5 instead of the project's compiler.
const lintPackages = /^(@typescript-eslint\/|typescript-eslint$|ts-api-utils$)/;
module.exports = {
  hooks: {
    readPackage(pkg) {
      if (lintPackages.test(pkg.name) && pkg.peerDependencies?.typescript) {
        delete pkg.peerDependencies.typescript;
        pkg.dependencies = { ...pkg.dependencies, typescript: "5.9.3" };
      }
      // minimatch <11.0.8 has glob/cache/escape advisories (GHSA-g3hv-75wg-m249,
      // GHSA-c859-jr93-m5j4, GHSA-cf2h-pxjq-68xw, GHSA-hqmv-qgp3-jx75).
      if (pkg.name === "@typescript-eslint/typescript-estree" && pkg.dependencies?.minimatch) {
        pkg.dependencies = { ...pkg.dependencies, minimatch: "11.0.10" };
      }
      return pkg;
    },
  },
};
