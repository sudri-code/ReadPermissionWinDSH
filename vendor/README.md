# Vendored modules

`cosmokit.js` and `schemastery.mjs` are unmodified distribution builds from the
Cordis/Schemastery projects (MIT). They are vendored because a Harness bundle
directory does not get its own `node_modules`, and the plugin loader resolves
only the bundle's own imports.

- upstream: <https://github.com/shigma/cordis>
- license: MIT

Do not edit these files; update them from the matching Harness release.
