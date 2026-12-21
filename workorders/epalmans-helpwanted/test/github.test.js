'use strict';

const test = require('node:test');
const assert = require('node:assert');
const github = require('../lib/github');

test('infoFromUrl parses owner and repo from a GitHub URL', () => {
    assert.deepStrictEqual(github.infoFromUrl('https://github.com/epalmans/helpwanted'), {
        repo: 'helpwanted',
        owner: 'epalmans',
        url: 'https://github.com/epalmans/helpwanted'
    });
});

test('infoFromUrl ignores a trailing slash', () => {
    const info = github.infoFromUrl('https://github.com/epalmans/helpwanted/');
    assert.strictEqual(info.owner, 'epalmans');
    assert.strictEqual(info.repo, 'helpwanted');
    assert.strictEqual(info.url, 'https://github.com/epalmans/helpwanted/');
});
