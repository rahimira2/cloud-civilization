'use strict';

const test = require('node:test');
const assert = require('node:assert');
const packageJson = require('../lib/packageJson');

const { extractGithubInfo } = packageJson;

test('extractGithubInfo reads an object repository', () => {
    assert.deepStrictEqual(
        extractGithubInfo({ url: 'git+https://github.com/owner/repo.git' }),
        { repo: 'repo', owner: 'owner', url: 'https://github.com/owner/repo' }
    );
});

test('extractGithubInfo reads a string repository', () => {
    assert.deepStrictEqual(
        extractGithubInfo('https://github.com/owner/repo'),
        { repo: 'repo', owner: 'owner', url: 'https://github.com/owner/repo' }
    );
});

test('extractGithubInfo returns null when repository is missing', () => {
    assert.strictEqual(extractGithubInfo(undefined), null);
    assert.strictEqual(extractGithubInfo(null), null);
    assert.strictEqual(extractGithubInfo({}), null);
});

test('extractGithubInfo returns null for non-GitHub repositories', () => {
    assert.strictEqual(extractGithubInfo({ url: 'https://gitlab.com/owner/repo.git' }), null);
});
