# Context: IPA Swissknife

Standalone repository for the IPA Swissknife desktop app.

# Folder structure rules
- Application source: `App/`
- All documentation: `Docs/`
- `App/node_modules/`, `App/dist/` and `App/bin/` are build output and are not committed (see `App/.gitignore`).

# Working in the app
```sh
cd App
npm install        # first time only
npm test
npm start          # run from source
npm run package    # build dist/IPA Swissknife.app, then sign it
npm run bundle     # package, then write dist/IPA-Swissknife-<version>-arm64.tar.gz
scripts/build-helper.sh   # rebuild bin/appstore-helper (needs Go)
```
