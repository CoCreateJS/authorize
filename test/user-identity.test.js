import assert from 'node:assert/strict';
import test from 'node:test';
import authorize from '../src/index.js';

test('user authorization resolves the identity by userId, not the key record uuid', async () => {
    const requests = [];
    const server = {
        db: { async execute(request) {
            requests.push(request);
            return { object: [{ uuid: 'independent-key-record', type: 'user', status: 'active', userId: 'user-1', authorize: true }] };
        } },
        async evaluate() { return true; }
    };
    const service = authorize.init(server);
    const payload = { organizationId: 'org-1', host: 'app.example.test', userId: 'user-1', execute: 'db.object.read' };
    assert.equal(await service.request(payload), true);

    const userCondition = requests[0].filter.query.$or.find(condition => condition.type === 'user');
    assert.deepEqual(userCondition, { userId: 'user-1', type: 'user', status: 'active' });
    assert.equal(Object.hasOwn(payload, 'authorize'), false);
});
