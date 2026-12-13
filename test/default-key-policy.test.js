import assert from 'node:assert/strict';
import test from 'node:test';
import Evaluate from '../../evaluate/src/server.js';
import Authorize from '../src/index.js';

const allowedExecutions = [
    'checkSession', 'signIn', 'signUp', 'acceptInvite', 'forgotPassword',
    'resetPassword', 'updateUserStatus', 'isUnique', 'inviteUser',
    'workflow.onboardOrganization'
];
const executeBranches = Object.fromEntries(allowedExecutions.map(execute => [execute, true]));
executeBranches['db.object.read'] = {
    '$if': {
        '$payload.array': {
            '$eq': {
                ai: true,
                'blog-posts': true,
                '$else': false
            }
        }
    }
};
executeBranches['$else'] = false;

const defaultPolicy = {
    '$if': {
        '$payload.execute': {
            '$eq': executeBranches
        }
    }
};

test('default key authorizes sign-in and session checks without a supplied API key', async t => {
    const service = Authorize.init({
        db: { async execute() {
            return { object: [{ default: true, type: 'apiKey', status: 'active', authorize: defaultPolicy }] };
        } },
        evaluate: Evaluate.init({})
    });
    t.after(() => Authorize.init({}));

    for (const execute of ['checkSession', 'signIn']) {
        const payload = { execute, organizationId: 'org', host: 'app.example.test' };
        assert.equal(await service.request(payload), true, `${execute} should use the default key`);
    }

    const callerFlagPayload = { execute: 'notAllowed', authorize: true, organizationId: 'org', host: 'app.example.test' };
    for (const payload of [
        callerFlagPayload,
        { execute: 'db.object.read', array: 'users', organizationId: 'org', host: 'app.example.test' }
    ]) {
        assert.equal(await service.request(payload), false);
    }
    assert.equal(callerFlagPayload.authorize, true, 'a caller field must not determine the decision');
});

test('boolean AST results grant while Evaluate mutations remain on the payload', async t => {
    const service = Authorize.init({
        db: { async execute() {
            return { object: [{ default: true, type: 'apiKey', status: 'active', authorize: {
                '$if': {
                    '$payload.execute': {
                        '$eq': {
                            checkSession: { '$payload.sanitized': true, '$return': true },
                            signIn: true,
                            '$else': false
                        }
                    }
                }
            } }] };
        } },
        evaluate: Evaluate.init({})
    });
    t.after(() => Authorize.init({}));

    const payload = { execute: 'checkSession', organizationId: 'org', host: 'app.example.test' };
    assert.equal(await service.request(payload), true);
    assert.equal(payload.sanitized, true);
});
