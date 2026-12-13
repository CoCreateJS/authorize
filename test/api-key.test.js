import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { init, request } from '../src/index.js';

test('explicit API key authorization reads the apiKey record from the keys array', async t => {
    const apiKey = 'test-api-key';
    const query = [];
    const evaluated = [];
    init({
        db: { async execute(payload) {
            query.push(payload);
            return { object: [
                { type: 'apiKey', status: 'active', apiKey, authorize: true }
            ] };
        } },
        async evaluate(payload) { evaluated.push(payload); return true; }
    });
    t.after(() => init({}));

    const payload = { execute: 'db.object.read', organizationId: 'org', apiKey };
    assert.equal(await request(payload), true);
    assert.equal(query.length, 1);
    assert.equal(query[0].array, 'keys');
    assert.deepEqual(query[0].filter.query.$or, [
        { default: true, type: 'apiKey', status: 'active' },
        { apiKey, type: 'apiKey', status: 'active' },
        { apiKeyHash: createHash('sha256').update(apiKey).digest('hex'), type: 'apiKey', status: 'active' }
    ]);
    assert.equal(evaluated.length, 1);
    assert.equal(evaluated[0].payload, payload);
    assert.equal(Object.hasOwn(payload, 'authorize'), false);
});
