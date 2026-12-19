'use strict';

module.exports = {
    upgrade: true,
    reject: [
        // only works as ESM
        'chai',
        // @peculiar 3.x is ESM only. vmc is required by mailauth, whose CLI and EmailEngine are
        // bundled into @yao-pkg/pkg binaries that can only load a CommonJS module graph, so the
        // whole @peculiar family stays on the 2.x line (x509 too, the test helper uses both)
        '/^@peculiar\\//'
    ]
};
