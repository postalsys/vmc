'use strict';

// Root certificates from https://bimigroup.org/vmc-issuers/

const path = require('path');
const fs = require('fs');
const { parsePemBundle } = require('./lib/tools');

const ROOT_STORE_DIR = path.join(__dirname, 'data', 'root-store');
const OUTPUT_FILE = path.join(__dirname, 'data', 'root-store.json');

// Returns the root store contents built from the PEM files, in the same form as data/root-store.json
function buildRootStore() {
    // Sorted, as directory listing order differs between file systems
    const pemFiles = fs
        .readdirSync(ROOT_STORE_DIR)
        .filter(file => file.endsWith('.pem'))
        .sort();

    const rootCerts = [];
    for (const file of pemFiles) {
        const certs = parsePemBundle(fs.readFileSync(path.join(ROOT_STORE_DIR, file)));
        rootCerts.push(...(certs || []));
    }

    // Same layout prettier gives the file, so formatting the repository leaves it unchanged
    return JSON.stringify(rootCerts, null, 4) + '\n';
}

if (require.main === module) {
    fs.writeFileSync(OUTPUT_FILE, buildRootStore());
}

module.exports = { buildRootStore, OUTPUT_FILE };
